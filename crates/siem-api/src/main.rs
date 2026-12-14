use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};
use serde_json::json;
use siem_api::app::{AppState, router};
use siem_api::auth::{hash_password, validate_username};
use siem_api::config::Config;
use siem_api::store::{AuditFilter, Store};
use siem_clickhouse::ClickHouse;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "SIEM web API")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/siem/api.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the web server.
    Run,
    /// Manage accounts. There is no default account: create the first one here.
    #[command(subcommand)]
    User(UserCommand),
    /// Print the newest audit log entries.
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create an account. Asks for the password, or reads it from stdin.
    Add {
        username: String,
    },
    /// Set a new password and log the user out everywhere.
    Passwd {
        username: String,
    },
    List,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    let config = Config::load(&cli.config)?;
    let store = Store::open(&config.database)?;
    match cli.command {
        Command::Run => run(config, store).await,
        Command::User(command) => manage_users(command, &store).await,
        Command::Audit { limit } => {
            for e in store.audit_entries(AuditFilter::newest(limit)).await? {
                // {:?} escapes control characters, so a hostile search text cannot
                // send escape sequences to the terminal.
                println!(
                    "{} {} {} {} {} {:?}",
                    e.at.to_rfc3339(),
                    e.username,
                    e.ip,
                    e.action,
                    e.outcome,
                    e.detail
                );
            }
            Ok(())
        }
    }
}

async fn run(config: Config, store: Store) -> anyhow::Result<()> {
    // Creating the client also selects the TLS crypto backend, so it comes first.
    let clickhouse = ClickHouse::new(&config.clickhouse, Duration::from_secs(20))?;
    if store.usernames().await?.is_empty() {
        tracing::warn!("no accounts exist yet; create one with: siem-api user add <name>");
    }
    let tls = RustlsConfig::from_pem_file(&config.cert_file, &config.key_file)
        .await
        .context("loading the TLS certificate and key")?;
    let app = router(AppState::new(store, clickhouse)?, &config.web_dir);

    let handle = Handle::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::spawn({
        let handle = handle.clone();
        async move {
            tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
            handle.graceful_shutdown(Some(Duration::from_secs(10)));
        }
    });
    tracing::info!(listen = %config.listen, "API listening (https)");
    axum_server::bind_rustls(config.listen, tls)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

async fn manage_users(command: UserCommand, store: &Store) -> anyhow::Result<()> {
    let audit = async |action, username: &str| {
        store.audit("(command line)", "", action, "success", json!({ "username": username })).await
    };
    match command {
        UserCommand::Add { username } => {
            validate_username(&username)?;
            if store.find_user(&username).await?.is_some() {
                bail!("user {username} already exists");
            }
            store.add_user(&username, &hash_password(&read_password()?)?).await?;
            audit("user.add", &username).await?;
            println!("created user {username}");
        }
        UserCommand::Passwd { username } => {
            if !store.set_password(&username, &hash_password(&read_password()?)?, None).await? {
                bail!("no such user: {username}");
            }
            audit("user.passwd", &username).await?;
            println!("password changed; existing sessions ended");
        }
        UserCommand::List => {
            for name in store.usernames().await? {
                println!("{name}");
            }
        }
    }
    Ok(())
}

/// Not a command line argument, because those end up in shell history and `ps`.
fn read_password() -> anyhow::Result<String> {
    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    let password = rpassword::prompt_password("Password (at least 12 characters): ")?;
    if password != rpassword::prompt_password("Repeat password: ")? {
        bail!("the passwords do not match");
    }
    Ok(password)
}
