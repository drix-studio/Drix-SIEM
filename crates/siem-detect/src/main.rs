use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use clap::{Parser, Subcommand};
use siem_clickhouse::ClickHouse;
use siem_detect::config::Config;
use siem_detect::engine::Engine;
use siem_detect::intel::Updater;
use siem_detect::{quiet, rules};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{MissedTickBehavior, interval};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "SIEM detection: rules, alerts and threat intelligence")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/siem/detect.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the rules every interval and keep the threat intelligence up to date.
    Run,
    /// Check the rule files and list the rules, without ClickHouse.
    Rules,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Rules => {
            for rule in rules::load(&config.rules_dir)? {
                println!("{:<28} {:<8} {}", rule.id, rule.severity.as_str(), rule.name);
            }
            Ok(())
        }
        Command::Run => run(config).await,
    }
}

async fn run(config: Config) -> anyhow::Result<()> {
    let clickhouse = ClickHouse::new(&config.clickhouse, Duration::from_secs(60))?;
    let rules = rules::load(&config.rules_dir)?;
    // ClickHouse may still be starting.
    let mut engine = loop {
        match Engine::new(clickhouse.clone(), rules.clone()).await {
            Ok(engine) => break engine,
            Err(error) => {
                tracing::warn!(%error, "waiting for ClickHouse");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    };

    if config.intel.enabled {
        let updater = Updater::new(config.intel.clone(), clickhouse.clone())?;
        // Downloads take a while; detection must not wait for them.
        tokio::spawn(async move {
            let mut timer = interval(Duration::from_secs(15 * 60));
            timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                timer.tick().await;
                updater.update(Utc::now()).await;
            }
        });
    }

    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut timer = interval(config.interval);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tracing::info!(interval = ?config.interval, rules = engine.rules().len(), "detection running");
    loop {
        tokio::select! {
            _ = timer.tick() => {}
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
        }
        let now = Utc::now();
        engine.run(now).await;
        if config.quiet_devices.enabled {
            match quiet::check(&clickhouse, &config.quiet_devices, now).await {
                Ok(alerts) => {
                    engine.raise(alerts).await;
                }
                Err(error) => tracing::warn!(%error, "cannot check for quiet devices"),
            }
        }
    }
}
