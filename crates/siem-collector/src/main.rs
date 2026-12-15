use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use chrono::Utc;
use clap::{Parser, Subcommand};
use siem_collector::Collector;
use siem_collector::config::Config;
use siem_parser::ParseContext;
use siem_schema::Transport;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "SIEM log collector")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Receive logs and store them in ClickHouse.
    Run {
        #[arg(long, default_value = "/etc/siem/collector.toml")]
        config: PathBuf,
    },
    /// Read raw log lines on stdin and print the normalised events as JSON.
    /// Stores nothing. Useful for checking how a log format is understood.
    Parse {
        /// Time zone for lines that do not state one.
        #[arg(long, default_value = "UTC")]
        timezone: chrono_tz::Tz,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Run { config } => run(Config::load(&config)?),
        Command::Parse { timezone } => parse_stdin(timezone),
    }
}

#[tokio::main]
async fn run(config: Config) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let collector = Collector::start(config).await?;
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("stopping; flushing buffered events");
    collector.stop().await;
    Ok(())
}

fn parse_stdin(default_zone: chrono_tz::Tz) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().split(b'\n') {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let ctx = ParseContext {
            received_at: Utc::now(),
            sender_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            // Local debugging of operator-supplied input: show the richest interpretation,
            // as the collector would on the TLS agent port.
            transport: Transport::Tls,
            default_zone,
        };
        serde_json::to_writer_pretty(&mut out, &siem_parser::parse(&line, &ctx))?;
        writeln!(out)?;
    }
    Ok(())
}
