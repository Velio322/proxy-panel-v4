use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tokio::sync::watch;
use tracing::info;

use sable_deaddrop::config::{ClientConfig, ExitConfig};
use sable_deaddrop::crypto::Cipher;
use sable_deaddrop::{mock_s3, tunnel};

#[derive(Parser)]
#[command(name = "sable-deaddrop", version, about = "White-S3 Dead-Drop Relay + DNS Doorbell (Research PoC)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a random 32-byte ChaCha20-Poly1305 PSK (64 hex characters)
    Keygen,
    /// Run local SOCKS5 client talking only to white S3 + optional DNS doorbell
    Client {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run foreign exit relay polling S3 and optionally serving DNS doorbell
    Exit {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run an in-memory S3-compatible mock server for local lab testing
    MockS3 {
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let (tx, rx) = watch::channel(false);

    match cli.command {
        Commands::Keygen => {
            println!("{}", Cipher::generate_hex());
            return Ok(());
        }
        Commands::Client { config } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("failed reading {}", config.display()))?;
            let cfg: ClientConfig = serde_json::from_str(&raw)?;
            let (addr, sid) = tunnel::run_client(cfg, rx).await?;
            info!(%addr, %sid, "sable-deaddrop client running (Ctrl+C to stop)");
        }
        Commands::Exit { config } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("failed reading {}", config.display()))?;
            let cfg: ExitConfig = serde_json::from_str(&raw)?;
            let db_addr = tunnel::run_exit(cfg, rx).await?;
            info!(?db_addr, "sable-deaddrop exit running (Ctrl+C to stop)");
        }
        Commands::MockS3 { listen } => {
            let (addr, _state) = mock_s3::spawn_mock_s3(&listen, rx).await?;
            info!(%addr, "mock-s3 listening (Ctrl+C to stop)");
        }
    }

    tokio::signal::ctrl_c().await?;
    let _ = tx.send(true);
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    Ok(())
}
