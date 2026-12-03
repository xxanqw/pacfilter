use std::{
    fs::{self, OpenOptions},
    io::{Write, stdout},
    path::PathBuf,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::{
    config::Config,
    repository::snapshot::{State, Store},
    server::routes::{self, StatusView},
    sync,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(
        short,
        long,
        global = true,
        env = "PACFILTER_CONFIG",
        default_value = "/etc/pacfilter/config.toml"
    )]
    config: PathBuf,
    #[arg(long, global = true, env = "RUST_LOG", default_value = "info")]
    log_level: String,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the latest snapshot and synchronize periodically.
    Serve,
    /// Synchronize and publish a snapshot once.
    Sync,
    /// Check the live upstream selection without publishing it.
    Validate,
    /// Display the persisted synchronization status.
    Status,
    /// List packages in the current snapshot.
    List,
    /// Initialize or check a configuration file.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Create an example configuration at the configured path.
    Init,
    /// Check configuration syntax and static constraints.
    Check,
}

pub async fn run() -> Result<()> {
    let args = Cli::parse();
    let filter =
        tracing_subscriber::EnvFilter::try_new(&args.log_level).context("invalid log level")?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    if matches!(
        args.command,
        Command::Config {
            command: ConfigCommand::Init
        }
    ) {
        if let Some(parent) = args
            .config
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.config)
            .with_context(|| format!("create {}", args.config.display()))?;
        file.write_all(include_bytes!("../examples/config.toml"))?;
        return print_ok(args.json, &format!("Created {}", args.config.display()));
    }
    let config = Config::read(&args.config)?;
    match args.command {
        Command::Serve => routes::serve(config).await,
        Command::Sync => print_status(&sync::run(&config).await?, &config, args.json),
        Command::Validate => {
            let packages = sync::validate(&config).await?;
            if args.json {
                json(&packages)
            } else {
                print_ok(false, &format!("Validated {} packages", packages.len()))
            }
        }
        Command::Status => print_status(&Store::new(&config).read()?, &config, args.json),
        Command::List => {
            let state = Store::new(&config).read()?;
            let current = state
                .current(&config)
                .context("no available repository snapshot")?;
            if args.json {
                json(&current.packages.values().collect::<Vec<_>>())
            } else {
                for package in current.packages.values() {
                    println!(
                        "{}\t{}\t{}\t{}",
                        package.name, package.version, package.architecture, package.source
                    );
                }
                Ok(())
            }
        }
        Command::Config { .. } => print_ok(args.json, "Configuration is valid"),
    }
}

fn print_status(state: &State, config: &Config, machine: bool) -> Result<()> {
    let status = StatusView::new(state, config);
    if machine {
        return json(&status);
    }
    println!("Repository: {}", status.repository);
    println!("Serving: {}", status.serving);
    if let Some(version) = status.snapshot_version {
        println!(
            "Snapshot: {version} ({} packages, signed: {})",
            status.package_count, status.signed
        );
    }
    if let Some(time) = status.sync.last_success {
        println!(
            "Last successful sync: {}",
            humantime::format_rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(time))
        );
    }
    if let Some(error) = &status.sync.error {
        println!("Last synchronization error: {error}");
    }
    Ok(())
}

fn print_ok(machine: bool, message: &str) -> Result<()> {
    if machine {
        json(&serde_json::json!({ "ok": true, "message": message }))
    } else {
        println!("{message}");
        Ok(())
    }
}

fn json(value: &impl Serialize) -> Result<()> {
    let mut out = stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}
