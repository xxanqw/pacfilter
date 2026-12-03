use std::{path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use tempfile::tempdir;
use tokio::{fs, process::Command, time::timeout};

use crate::config::Signing;

const SIGNATURE_LIMIT: u64 = 128 * 1024;

pub async fn verify(keyring: &Path, data: &[u8], signature: &[u8], limit: Duration) -> Result<()> {
    ensure!(
        signature.len() as u64 <= SIGNATURE_LIMIT,
        "database signature is too large"
    );
    let temp = tempdir()?;
    let data_path = temp.path().join("upstream.db");
    let signature_path = temp.path().join("upstream.db.sig");
    fs::write(&data_path, data).await?;
    fs::write(&signature_path, signature).await?;
    let mut command = Command::new("gpgv");
    command
        .arg("--homedir")
        .arg(temp.path())
        .arg("--keyring")
        .arg(keyring)
        .arg("--")
        .arg(&signature_path)
        .arg(&data_path);
    run(command, limit)
        .await
        .context("verify upstream database signature")
}

pub async fn sign(config: &Signing, dir: &Path, artifact: &str, limit: Duration) -> Result<()> {
    let path = dir.join(artifact);
    let output = dir.join(format!("{artifact}.sig"));
    let mut command = Command::new("gpg");
    command
        .args([
            "--batch",
            "--no-tty",
            "--pinentry-mode",
            "error",
            "--homedir",
        ])
        .arg(&config.homedir)
        .arg("--local-user")
        .arg(&config.key)
        .arg("--output")
        .arg(&output)
        .args(["--detach-sign", "--"])
        .arg(&path);
    run(command, limit)
        .await
        .with_context(|| format!("sign {artifact}"))?;
    fs::File::open(output).await?.sync_all().await?;
    Ok(())
}

async fn run(mut command: Command, limit: Duration) -> Result<()> {
    let output = timeout(
        limit,
        command.stdin(Stdio::null()).kill_on_drop(true).output(),
    )
    .await
    .context("GnuPG timed out")??;
    ensure!(
        output.status.success(),
        "GnuPG exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

pub const fn signature_limit() -> u64 {
    SIGNATURE_LIMIT
}
