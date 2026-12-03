#![forbid(unsafe_code)]

mod cli;
mod config;
mod repository;
mod server;
mod signing;
mod sync;
mod upstream;
mod validation;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    if let Err(error) = cli::run().await {
        eprintln!("pacfilter: {error:#}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod test_cases;
