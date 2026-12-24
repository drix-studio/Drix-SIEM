//! Which programs talk to which addresses, and which ports are open.
//!
//! Operating systems do not log connections, so this compares snapshots: from `lsof`
//! on macOS, `ss` on Linux and `netstat` on Windows. Two limits follow: a connection
//! shorter than the interval can be missed, and without root the program behind
//! another user's connection is unknown (the connection itself is still seen).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::ensure;
use siem_schema::{Action, Category, Severity};
use tokio::process::Command;
use tokio::time::{Instant, MissedTickBehavior, interval};

use crate::event::AgentEvent;
use crate::queue::Queue;

const INTERVAL: Duration = Duration::from_secs(10);
/// A program that talks to the same address again within this time is not news.
/// Without this, one browser tab would fill the log.
const FORGET_AFTER: Duration = Duration::from_secs(30 * 60);

pub async fn run(queue: Queue) {
    let mut watcher = Watcher::default();
    let mut timer = interval(INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut warned = false;
    loop {
        timer.tick().await;
        match snapshot().await {
            Ok(sockets) => {
                warned = false;
                watcher.update(&sockets, Instant::now()).into_iter().for_each(|event| queue.push(event));
            }
            Err(error) if !warned => {
                warned = true;
                tracing::warn!(%error, "cannot list connections");
            }
            Err(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Socket {
    process: String,
    pid: String,
    user: String,
    local: SocketAddr,
    /// None for a port that is waiting for connections.
    remote: Option<SocketAddr>,
}

async fn snapshot() -> anyhow::Result<Vec<Socket>> {
    #[cfg(target_os = "linux")]
    return ss().await;
    #[cfg(windows)]
    return netstat().await;
    #[cfg(not(any(target_os = "linux", windows)))]
    return lsof().await;
}

#[cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
async fn lsof() -> anyhow::Result<Vec<Socket>> {
    let output = Command::new("/usr/sbin/lsof")
        // Numbers instead of names (looking names up would itself cause traffic), full
        // program names, and one field per line.
        .args(["-nP", "+c", "0", "-iTCP", "-sTCP:ESTABLISHED,LISTEN", "-FpcLn"])
        .kill_on_drop(true)
        .output()
        .await?;
    let text = String::from_utf8_lossy(&output.stdout);
    // lsof exits with 1 when it finds nothing, so only silence with an error counts.
    ensure!(
        !text.is_empty() || output.stderr.is_empty(),
        "lsof: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(parse(&text))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
async fn ss() -> anyhow::Result<Vec<Socket>> {
    let output =
        Command::new("ss").args(["-H", "-t", "-a", "-n", "-p", "-e"]).kill_on_drop(true).output().await?;
    ensure!(output.status.success(), "ss: {}", String::from_utf8_lossy(&output.stderr).trim());
    let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    Ok(parse_ss(&String::from_utf8_lossy(&output.stdout), &users))
}

#[cfg_attr(not(windows), allow(dead_code))]
async fn netstat() -> anyhow::Result<Vec<Socket>> {
    let output =
        Command::new("netstat").args(["-a", "-n", "-o", "-p", "TCP"]).kill_on_drop(true).output().await?;
    ensure!(output.status.success(), "netstat failed");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let v6 =
        Command::new("netstat").args(["-a", "-n", "-o", "-p", "TCPv6"]).kill_on_drop(true).output().await?;
    text.push_str(&String::from_utf8_lossy(&v6.stdout));
    let tasks = Command::new("tasklist").args(["/fo", "csv", "/nh"]).kill_on_drop(true).output().await?;
    Ok(parse_netstat(&text, &String::from_utf8_lossy(&tasks.stdout)))
}

/// `ss -Htanpe`: `ESTAB 0 0 10.0.0.5:22 10.0.0.9:51234 users:(("sshd",pid=812,fd=4)) uid:0 ino:1 ...`
pub fn parse_ss(text: &str, passwd: &str) -> Vec<Socket> {
    let names: HashMap<&str, &str> = passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            Some((fields.nth(1)?, name))
        })
        .collect();
    let mut sockets = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let (Some(state), Some(local), Some(peer)) = (tokens.first(), tokens.get(3), tokens.get(4)) else {
            continue;
        };
        let listening = match *state {
            "LISTEN" => true,
            "ESTAB" => false,
            _ => continue,
        };
        let Some(local) = ss_address(local) else { continue };
        let remote = if listening {
            None
        } else {
            match ss_address(peer) {
                Some(remote) => Some(remote),
                None => continue,
            }
        };
        let rest = tokens.get(5..).unwrap_or_default();
        let process = rest.iter().find_map(|t| t.strip_prefix("users:((\"")?.split('"').next()).unwrap_or("");
        let pid = rest.iter().find_map(|t| t.split("pid=").nth(1)?.split([',', ')']).next()).unwrap_or("");
        let uid = rest.iter().find_map(|t| t.strip_prefix("uid:")).unwrap_or("");
        let user = names.get(uid).copied().unwrap_or(uid);
        sockets.push(Socket {
            process: process.to_owned(),
            pid: pid.to_owned(),
            user: user.to_owned(),
            local,
            remote,
        });
    }
    sockets
}

/// `10.0.0.5:22`, `[::ffff:10.0.0.5]:22`, `*:22`, `127.0.0.53%lo:53`, `[fe80::1]%eth0:546`
fn ss_address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.rsplit_once(':')?;
    // The interface comes after a % sign; it is not part of the address.
    let ip = ip.split('%').next()?;
    if port == "*" {
        return None;
    }
    address(&format!("{ip}:{port}"))
}

/// `netstat -ano` lines with `tasklist /fo csv /nh` for the program names.
pub fn parse_netstat(text: &str, tasks: &str) -> Vec<Socket> {
    let names: HashMap<&str, &str> = tasks
        .lines()
        .filter_map(|line| {
            let mut fields = line.split("\",\"");
            let name = fields.next()?.trim_start_matches('"');
            Some((fields.next()?.trim_end_matches('"'), name))
        })
        .collect();
    let mut sockets = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let [proto, local, remote, state, pid] = tokens.as_slice() else { continue };
        if *proto != "TCP" {
            continue;
        }
        // The state is translated on some Windows languages; the remote side of a
        // listening socket is always port 0.
        let windows_address = |text: &str| {
            let (ip, port) = text.rsplit_once(':')?;
            // [fe80::1%12]: the zone after % is not part of the address.
            let ip = ip.trim_start_matches('[').trim_end_matches(']').split('%').next()?;
            Some(SocketAddr::new(ip.parse::<IpAddr>().ok()?.to_canonical(), port.parse().ok()?))
        };
        let (Some(local), Some(remote)) = (windows_address(local), windows_address(remote)) else { continue };
        let listening = remote.port() == 0;
        if !listening && !state.starts_with("ESTAB") {
            continue;
        }
        sockets.push(Socket {
            process: names.get(pid).copied().unwrap_or("").to_owned(),
            pid: (*pid).to_owned(),
            user: String::new(),
            local,
            remote: (!listening).then_some(remote),
        });
    }
    sockets
}

/// lsof: each line is a letter that says which field it is, followed by the value.
#[cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
fn parse(text: &str) -> Vec<Socket> {
    let (mut pid, mut process, mut user) = (String::new(), String::new(), String::new());
    let mut sockets = Vec::new();
    for line in text.lines() {
        let Some((field, value)) = line.split_at_checked(1) else { continue };
        match field {
            "p" => pid = value.to_owned(),
            "c" => process = unescape(value),
            "L" => user = value.to_owned(),
            "n" => {
                let (local, remote) = match value.split_once("->") {
                    Some((local, remote)) => (local, Some(remote)),
                    None => (value, None),
                };
                let remote = match remote.map(address) {
                    Some(None) => continue, // present but unreadable
                    Some(remote) => remote,
                    None => None,
                };
                let Some(local) = address(local) else { continue };
                sockets.push(Socket {
                    process: process.clone(),
                    pid: pid.clone(),
                    user: user.clone(),
                    local,
                    remote,
                });
            }
            _ => {}
        }
    }
    sockets
}

/// `1.2.3.4:443`, `[fe80:b::1]:443` or `*:8080`
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.rsplit_once(':')?;
    let ip = match ip.trim_start_matches('[').trim_end_matches(']') {
        "*" => IpAddr::from([0, 0, 0, 0]),
        ip => ip.parse::<IpAddr>().ok()?.to_canonical(),
    };
    Some(SocketAddr::new(ip, port.parse().ok()?))
}

/// lsof writes a space in a program name as `\x20`.
#[cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
fn unescape(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("\\x") {
        bytes.extend_from_slice(before.as_bytes());
        match after.get(..2).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) => {
                bytes.push(byte);
                rest = after.get(2..).unwrap_or_default();
            }
            None => {
                bytes.extend_from_slice(b"\\x");
                rest = after;
            }
        }
    }
    bytes.extend_from_slice(rest.as_bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Remembers what was already reported.
#[derive(Default)]
struct Watcher {
    /// Program, other side, and the port that identifies the service.
    connections: HashMap<(String, IpAddr, u16), Instant>,
    ports: HashSet<(String, SocketAddr)>,
    started: bool,
}

impl Watcher {
    fn update(&mut self, sockets: &[Socket], now: Instant) -> Vec<AgentEvent> {
        let mut events = Vec::new();
        let listening: HashSet<u16> =
            sockets.iter().filter(|s| s.remote.is_none()).map(|s| s.local.port()).collect();
        let mut ports = HashSet::new();

        for socket in sockets {
            let Some(remote) = socket.remote else {
                // Ports for this machine only are not reachable from the network.
                if !socket.local.ip().is_loopback() && ports.insert((socket.process.clone(), socket.local)) {
                    let known = self.ports.contains(&(socket.process.clone(), socket.local));
                    // Only a port that opens while the agent is running is news. The
                    // set already open at startup is seeded silently, so a restart
                    // (every deploy restarts the agent) does not re-report every
                    // listening port as if it had just opened.
                    if !known && self.started {
                        events.push(port_opened(socket));
                    }
                }
                continue;
            };
            if remote.ip().is_loopback() {
                continue;
            }
            let incoming = listening.contains(&socket.local.port());
            let service = if incoming { socket.local.port() } else { remote.port() };
            let key = (socket.process.clone(), remote.ip(), service);
            if self.connections.insert(key, now).is_none() {
                events.push(connection(socket, remote, incoming));
            }
        }
        self.connections.retain(|_, seen| now.saturating_duration_since(*seen) < FORGET_AFTER);
        self.ports = ports;
        self.started = true;
        events
    }
}

/// Without root, the program behind another user's socket is unknown.
fn program(socket: &Socket) -> &str {
    if socket.process.is_empty() { "A program" } else { &socket.process }
}

/// The full path of the executable behind a PID, from `/proc/<pid>/exe`. Empty if the
/// PID is unknown or the link cannot be read. This ties a connection to the exact
/// binary, next to the process-start events from the process source.
#[cfg(target_os = "linux")]
fn exe_for_pid(pid: &str) -> String {
    if pid.is_empty() {
        return String::new();
    }
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn exe_for_pid(_pid: &str) -> String {
    String::new()
}

fn connection(socket: &Socket, remote: SocketAddr, incoming: bool) -> AgentEvent {
    let (event_type, message, source, destination) = if incoming {
        let message = format!(
            "{remote} connected to port {} ({})",
            socket.local.port(),
            program(socket).to_lowercase()
        );
        ("connection_received", message, remote, socket.local)
    } else {
        ("connection_opened", format!("{} connected to {remote}", program(socket)), socket.local, remote)
    };
    let mut event = AgentEvent::new(Category::Network, event_type, message)
        .field("user", &socket.user)
        .field("src_ip", source.ip())
        .field("src_port", source.port())
        .field("dst_ip", destination.ip())
        .field("dst_port", destination.port())
        .field("pid", &socket.pid)
        .field("exe", exe_for_pid(&socket.pid));
    event.process = socket.process.clone();
    event.action = Action::Allowed;
    if incoming {
        event.severity = Severity::Low;
    }
    event
}

fn port_opened(socket: &Socket) -> AgentEvent {
    let port = socket.local.port();
    let message = format!("{} opened port {port} to the network", program(socket));
    let mut event = AgentEvent::new(Category::Network, "port_open", message)
        .field("user", &socket.user)
        .field("dst_port", port)
        .field("listen_address", socket.local.ip())
        .field("pid", &socket.pid)
        .field("exe", exe_for_pid(&socket.pid));
    event.process = socket.process.clone();
    event.severity = Severity::Low;
    event
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const LSOF: &str = "p458\ncBrave\\x20Browser\nLanna\nf19\nn192.168.1.5:58297->203.0.113.7:443\nf20\n\
                        n[fe80:b::1]:1024->[2001:db8::7]:443\nn127.0.0.1:5000->127.0.0.1:6000\np9\ncsshd\n\
                        Lanna\nf3\nn*:22\nf4\nn192.168.1.5:22->192.168.1.9:50000\nnbroken->x\nn127.0.0.1:631\n";

    fn get<'a>(event: &'a AgentEvent, name: &str) -> Option<&'a str> {
        event.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn reads_lsof_output() {
        let sockets = parse(LSOF);
        assert_eq!(sockets.len(), 6);
        let first = sockets.first().unwrap();
        assert_eq!((first.process.as_str(), first.user.as_str()), ("Brave Browser", "anna"));
        assert_eq!(first.remote, Some("203.0.113.7:443".parse().unwrap()));
    }

    #[test]
    fn reports_each_connection_once_and_in_the_right_direction() {
        let mut watcher = Watcher::default();
        let start = Instant::now();
        let events = watcher.update(&parse(LSOF), start);
        let types: Vec<_> = events.iter().map(|e| e.event_type).collect();
        // The port open at startup is seeded silently, not reported.
        assert_eq!(types, ["connection_opened", "connection_opened", "connection_received"]);
        let incoming = events.last().unwrap();
        assert_eq!((get(incoming, "src_ip"), get(incoming, "dst_port")), (Some("192.168.1.9"), Some("22")));

        assert!(watcher.update(&parse(LSOF), start + INTERVAL).is_empty());
        // Gone for a while, then back: news again.
        assert!(watcher.update(&[], start + FORGET_AFTER + INTERVAL * 2).is_empty());
        assert_eq!(watcher.update(&parse(LSOF), start + FORGET_AFTER * 2).len(), 4);
    }

    #[test]
    fn reads_ss_output() {
        let text = "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=601,fd=3)) ino:1 sk:2 cgroup:/x <->\n\
                    LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=5,fd=14)) uid:991\n\
                    LISTEN 0 128 [::]:8006 [::]:* users:((\"pveproxy\",pid=9,fd=6)) uid:33 ino:3\n\
                    ESTAB 0 0 10.0.0.5:22 10.0.0.9:51234 users:((\"sshd\",pid=812,fd=4)) timer:(keepalive,1min,0) uid:0\n\
                    ESTAB 0 0 [::ffff:10.0.0.5]:8006 [::ffff:10.0.0.9]:50000 uid:33\n\
                    TIME-WAIT 0 0 10.0.0.5:22 10.0.0.9:51000\n\
                    garbage\n";
        let passwd = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n";
        let sockets = parse_ss(text, passwd);
        assert_eq!(sockets.len(), 5);
        assert_eq!(sockets[0].process, "sshd");
        assert_eq!(sockets[1].local, "127.0.0.53:53".parse().unwrap());
        assert_eq!(sockets[2].user, "www-data");
        let ssh = &sockets[3];
        assert_eq!((ssh.pid.as_str(), ssh.user.as_str()), ("812", "root"));
        assert_eq!(ssh.remote, Some("10.0.0.9:51234".parse().unwrap()));
        assert_eq!(sockets[4].local, "10.0.0.5:8006".parse().unwrap(), "IPv4-mapped is written as IPv4");
        assert_eq!(sockets[4].process, "", "another user's program is unknown without root");
        let unknown = port_opened(&sockets[4]);
        assert_eq!(unknown.message, "A program opened port 8006 to the network");

        let mut watcher = Watcher::default();
        let now = Instant::now();
        // First poll seeds the open ports silently; a port is only reported once
        // the agent is already running and it then appears.
        watcher.update(&[], now);
        let types: Vec<_> = watcher.update(&sockets, now).iter().map(|e| e.event_type).collect();
        assert_eq!(types, ["port_open", "port_open", "connection_received", "connection_received"]);
    }

    #[test]
    fn reads_netstat_output() {
        let text = "\r\nActive Connections\r\n\r\n  Proto  Local Address  Foreign Address  State  PID\r\n\
                    TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1092\r\n\
                    TCP    192.168.1.5:49702      20.42.65.88:443        ESTABLISHED     5320\r\n\
                    TCP    192.168.1.5:49703      20.42.65.88:443        TIME_WAIT       0\r\n\
                    TCP    [::]:445               [::]:0                 LISTENING       4\r\n\
                    TCP    [fe80::1%12]:139       [fe80::2%12]:50000     ESTABLISHED     4\r\n";
        let tasks = "\"svchost.exe\",\"1092\",\"Services\",\"0\",\"12,345 K\"\r\n\"msedge.exe\",\"5320\",\"Console\",\"1\",\"99 K\"\r\n";
        let sockets = parse_netstat(text, tasks);
        assert_eq!(sockets.len(), 4);
        assert_eq!((sockets[0].process.as_str(), sockets[0].remote), ("svchost.exe", None));
        assert_eq!(sockets[1].process, "msedge.exe");
        assert_eq!(sockets[1].remote, Some("20.42.65.88:443".parse().unwrap()));
        assert_eq!(sockets[3].local, "[fe80::1]:139".parse().unwrap());
    }

    #[test]
    fn ports_opened_later_stand_out() {
        let mut watcher = Watcher::default();
        let now = Instant::now();
        assert!(watcher.update(&[], now).is_empty());
        let events = watcher.update(&parse("p1\ncnc\nLanna\nn*:4444\n"), now);
        assert_eq!(events.first().unwrap().severity, Severity::Low);
        assert_eq!(events.first().unwrap().message, "nc opened port 4444 to the network");
    }
}
