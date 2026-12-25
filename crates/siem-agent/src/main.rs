//! Sends security events from this computer to the SIEM.
//!
//! * macOS: screen locks, failed logins, remote logins (SSH), sudo, permission
//!   requests, XProtect.
//! * Linux: SSH, sudo, su, pkexec, console logins, new users and groups, password
//!   changes, cron changes, AppArmor denials, Proxmox logins and VM tasks, firewall
//!   drops, installed packages.
//! * Windows: logons, explicit-credential (run-as) logons, lockouts, account and
//!   group changes, cleared logs, new/changed services and scheduled tasks, Defender
//!   detections and actions, suspicious PowerShell.
//! * Everywhere: network connections and open ports, and a heartbeat.
//!
//! It only reads. Events go to the collector over TLS 1.3 with post-quantum key
//! exchange, and wait in memory while the collector cannot be reached.

mod connections;
mod event;
#[cfg(unix)]
mod fim;
mod linux;
#[cfg(unix)]
mod process;
mod queue;
mod respond;
mod ssh;
mod sudo;
mod tail;
mod transport;
mod unified_log;
mod uninstall;
mod update;
mod windows;

use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use clap::Parser;
use siem_schema::Category;
use tracing_subscriber::EnvFilter;

use crate::event::AgentEvent;
use crate::queue::{Queue, queue};
use crate::transport::Transport;

#[derive(Parser, Clone)]
#[command(version, about = "Sends security events from this computer to the SIEM")]
struct Cli {
    /// The collector's TLS address. The name must be in its certificate.
    #[arg(long, default_value = "localhost:6514")]
    server: String,
    /// The CA that signed the collector's certificate.
    #[arg(long, required_unless_present = "print")]
    ca_file: Option<PathBuf>,
    /// This device's sign-in certificate and key (agent sign-in). Both or neither.
    #[arg(long, requires = "key_file")]
    cert_file: Option<PathBuf>,
    #[arg(long, requires = "cert_file")]
    key_file: Option<PathBuf>,
    /// The name this computer gets in the SIEM. Default: its network name.
    #[arg(long)]
    host: Option<String>,
    /// The SIEM's public key (hex) for verifying commands it sends, such as a remote
    /// uninstall. Needs --serial. Without both, the agent accepts no commands.
    #[arg(long, requires = "serial")]
    command_key: Option<String>,
    /// This device's certificate serial (hex), so a command meant for it is accepted
    /// and one meant for another device is not. Needs --command-key.
    #[arg(long, requires = "command_key")]
    serial: Option<String>,
    /// Print the events instead of sending them, to see what would be shared.
    #[arg(long)]
    print: bool,
    /// Write the agent's own messages to this file instead of standard error.
    #[arg(long)]
    log_file: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let logger = tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false);
    match &cli.log_file {
        Some(path) => {
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            logger.with_writer(Mutex::new(file)).init();
        }
        None => logger.with_writer(std::io::stderr).init(),
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(run(cli))
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let host = cli.host.clone().unwrap_or_else(host_name);
    tracing::info!(host, version = env!("CARGO_PKG_VERSION"), "agent starting");
    let (queue, mut events) = queue();
    start_sources(&queue);
    tokio::spawn(connections::run(queue.clone()));
    tokio::spawn(report_status(queue));

    let work = async {
        match cli.ca_file {
            Some(ca_file) if !cli.print => {
                let cert = cli.cert_file.as_deref().zip(cli.key_file.as_deref());
                let command = cli.command_key.as_deref().zip(cli.serial.as_deref());
                Transport::new(cli.server, &ca_file, cert, host, command)?.run(events).await;
            }
            _ => {
                while let Some(event) = events.recv().await {
                    println!("{}", event.to_syslog(&host));
                }
            }
        }
        anyhow::Ok(())
    };
    tokio::select! {
        result = work => result,
        () = stopped() => {
            tracing::info!("agent stopping");
            Ok(())
        }
    }
}

fn start_sources(queue: &Queue) {
    #[cfg(target_os = "linux")]
    {
        tokio::spawn(linux::run_journal(queue.clone()));
        tokio::spawn(linux::run_packages(queue.clone()));
        tokio::spawn(process::run(queue.clone()));
        tokio::spawn(fim::run(queue.clone()));
    }
    #[cfg(windows)]
    tokio::spawn(windows::run(queue.clone()));
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let user = output_of("/usr/bin/id", &["-un"]).unwrap_or_default();
        tokio::spawn(unified_log::run(queue.clone(), user));
    }
}

/// When the service manager (systemd, launchd, Task Scheduler) or a person stops us.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            (Ok(mut terminate), Ok(mut interrupt)) => {
                tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
            }
            _ => std::future::pending().await,
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn host_name() -> String {
    let name = if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|n| n.trim().to_owned())
    } else if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        output_of("/usr/sbin/scutil", &["--get", "LocalHostName"])
    };
    name.filter(|n| !n.is_empty()).unwrap_or_else(|| "unknown".to_owned())
}

/// The platform key this build runs on, matching the names the SIEM serves binaries
/// under, so the dashboard can compare the running agent against the latest build.
const AGENT_PLATFORM: &str = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    "linux-x86_64"
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    "linux-aarch64"
} else if cfg!(windows) {
    "windows-x86_64"
} else {
    "macos"
};

/// The sha256 of the running agent binary, as hex. This is the agent's version: it
/// changes with every build, so the SIEM can tell an agent apart from the latest one
/// just by comparing it to the hash of the binary it would install now. None if the
/// binary cannot be read (then the dashboard simply shows no version).
fn binary_hash() -> Option<String> {
    use sha2::{Digest, Sha256};
    let path = std::env::current_exe().ok()?;
    let bytes = std::fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// A sign of life, so that silence means something is wrong. Also carries the agent's
/// version (its binary hash) and platform, so the Devices page can flag agents that
/// are behind the latest build.
async fn report_status(queue: Queue) {
    // Hashing the binary reads it off disk once; do it off the runtime thread.
    let version = tokio::task::spawn_blocking(binary_hash).await.ok().flatten();
    let mut started = false;
    loop {
        let dropped = queue.dropped();
        let (event_type, message) = if started {
            ("agent_alive", format!("The agent is running; {dropped} events lost since it started"))
        } else {
            ("agent_started", format!("The agent {} started", env!("CARGO_PKG_VERSION")))
        };
        started = true;
        let mut event = AgentEvent::new(Category::System, event_type, message)
            .field("events_lost", dropped)
            .field("agent_platform", AGENT_PLATFORM)
            .field("agent_version", version.as_deref().unwrap_or(""));
        event.process = "siem-agent".to_owned();
        queue.push(event);
        tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    }
}

fn output_of(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (output.status.success() && !text.is_empty()).then_some(text)
}
