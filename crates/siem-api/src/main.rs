use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};
use rustls_pki_types::ServerName;
use serde_json::json;
use siem_api::app::{AppState, router};
use siem_api::auth::{hash_password, validate_username};
use siem_api::config::Config;
use siem_api::store::{AuditFilter, Store};
use siem_clickhouse::ClickHouse;
use siem_tls::KeyExchange;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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
    /// List the roles and their permissions.
    #[command(subcommand)]
    Role(RoleCommand),
    /// Issue a sign-in certificate for a local agent (used by scripts/mac-logs.sh).
    /// Prints the certificate then the private key to standard output.
    AgentCert { name: String },
    /// Print the newest audit log entries.
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Open the web page like a browser would, and show how the connection is
    /// encrypted. Fails unless it is TLS 1.3 with post-quantum key exchange.
    Probe {
        /// host:port of the web page.
        address: String,
        /// The CA that signed its certificate.
        #[arg(long, default_value = "/run/secrets/ca_crt")]
        ca: PathBuf,
    },
}

#[derive(Subcommand)]
enum RoleCommand {
    List,
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create an account. Asks for the password, or reads it from stdin. Its
    /// permissions are copied from the named preset (see `siem-api role list`).
    Add {
        username: String,
        /// The permission preset to start from (see `siem-api role list`).
        /// Default: Administrator. Permissions can be tuned per account in the UI.
        #[arg(long, default_value = siem_api::perm::ADMINISTRATOR)]
        role: String,
    },
    /// Set an account's permissions from a preset (see `siem-api role list`).
    Role {
        username: String,
        role: String,
    },
    /// Set a new password and log the user out everywhere.
    Passwd {
        username: String,
    },
    /// Delete an account and end its sessions.
    Del {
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
    if let Command::Probe { address, ca } = &cli.command {
        // Needs neither the configuration nor the database.
        return probe(address, ca).await;
    }
    let config = Config::load(&cli.config)?;
    let store = Store::open(&config.database)?;
    match cli.command {
        Command::Run => run(config, store).await,
        Command::User(command) => manage_users(command, &store).await,
        Command::AgentCert { name } => {
            let agents = config.agents.as_ref().context("agent sign-in is not configured in api.toml")?;
            let device = siem_api::signing::issue(&agents.agent_ca_cert, &agents.agent_ca_key, &name)?;
            store.record_agent_cert(&device.serial, &name, "(command line)", None).await?;
            store
                .audit(
                    "(command line)",
                    "",
                    "agent.enroll",
                    "success",
                    json!({ "name": name, "serial": device.serial }),
                )
                .await?;
            print!("{}{}", device.cert_pem, device.key_pem);
            Ok(())
        }
        Command::Role(RoleCommand::List) => {
            for role in store.roles().await? {
                let perms: Vec<&str> = role.permissions.iter().map(|p| p.as_str()).collect();
                println!("{:<16} {}", role.name, perms.join(", "));
            }
            Ok(())
        }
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
        Command::Probe { .. } => Ok(()),
    }
}

async fn run(config: Config, store: Store) -> anyhow::Result<()> {
    // Creating the client also selects the TLS crypto backend, so it comes first.
    let clickhouse = ClickHouse::new(&config.clickhouse, Duration::from_secs(20))?;
    if store.usernames().await?.is_empty() {
        tracing::warn!("no accounts exist yet; create one with: siem-api user add <name>");
    }
    // TLS 1.3 with the post-quantum key exchange only. Behind Envoy that is the
    // only client; without it, every current browser supports it.
    let mut tls =
        siem_tls::server_config(&config.cert_file, &config.key_file, None, KeyExchange::PostQuantum)
            .context("loading the TLS certificate and key")?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = RustlsConfig::from_config(Arc::new(tls));
    if let Some(agents) = &config.agents {
        siem_api::agents::write_revocation_file(&store, &agents.revocation_file)
            .await
            .context("writing the agent revocation file")?;
        // Rebuild the files the collector relays to agents from the waiting commands.
        let key = siem_api::commands::signing_key(&store).await.context("loading the command key")?;
        let dir = siem_api::commands::command_dir(&agents.revocation_file);
        siem_api::commands::write_command_files(&store, &dir, &key, Some(&agents.dir))
            .await
            .context("writing the agent command files")?;
    }
    let app = router(
        AppState::new(store, clickhouse, config.trusted_proxies.clone(), config.agents.clone())?,
        &config.web_dir,
    );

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
        UserCommand::Add { username, role } => {
            validate_username(&username)?;
            if store.find_user(&username).await?.is_some() {
                bail!("user {username} already exists");
            }
            let perms = store
                .roles()
                .await?
                .into_iter()
                .find(|r| r.name.eq_ignore_ascii_case(&role))
                .map(|r| r.permissions)
                .ok_or_else(|| anyhow::anyhow!("unknown preset {role:?}; see: siem-api role list"))?;
            store.add_user(&username, &hash_password(&read_password()?)?, &perms).await?;
            audit("user.add", &username).await?;
            println!("created user {username} with {} permissions (from {role})", perms.len());
        }
        UserCommand::Del { username } => {
            if !store.delete_user(&username).await? {
                bail!("no such user: {username}");
            }
            audit("user.delete", &username).await?;
            println!("deleted user {username}");
        }
        UserCommand::Role { username, role } => {
            let perms = store
                .roles()
                .await?
                .into_iter()
                .find(|r| r.name.eq_ignore_ascii_case(&role))
                .map(|r| r.permissions)
                .ok_or_else(|| anyhow::anyhow!("unknown preset {role:?}; see: siem-api role list"))?;
            if !store.set_user_permissions(&username, &perms).await? {
                bail!("no such user: {username}");
            }
            audit("user.permissions", &username).await?;
            println!("{username} now has the {role} permissions ({})", perms.len());
        }
        UserCommand::Passwd { username } => {
            if !store.set_password(&username, &hash_password(&read_password()?)?, None).await? {
                bail!("no such user: {username}");
            }
            audit("user.passwd", &username).await?;
            println!("password changed; existing sessions ended");
        }
        UserCommand::List => {
            for u in store.users().await? {
                let perms = u.permissions.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ");
                println!("{:<20} {}", u.username, if perms.is_empty() { "(no permissions)" } else { &perms });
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

async fn probe(address: &str, ca: &Path) -> anyhow::Result<()> {
    let (host, _port) = address.rsplit_once(':').context("give the address as host:port")?;
    let name = ServerName::try_from(host.to_owned()).context("invalid host name")?;
    let connector =
        tokio_rustls::TlsConnector::from(Arc::new(siem_tls::client_config(ca, KeyExchange::PostQuantum)?));
    let check = async {
        let tcp = TcpStream::connect(address).await?;
        let mut tls = connector.connect(name, tcp).await.context("TLS handshake")?;
        let described = siem_tls::describe(tls.get_ref().1);
        let request = format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        tls.take(4096).read_to_end(&mut response).await?;
        let status = String::from_utf8_lossy(&response).lines().next().unwrap_or_default().to_owned();
        if !status.starts_with("HTTP/1.1 200") {
            bail!("unexpected answer: {status:?}");
        }
        anyhow::Ok(described)
    };
    let described = tokio::time::timeout(Duration::from_secs(5), check).await.context("timed out")??;
    println!("{described}");
    Ok(())
}
