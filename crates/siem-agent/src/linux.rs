#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! Security events on Linux, from the systemd journal and dpkg's log.
//!
//! The journal is asked for a handful of programs only (`journalctl` filters before
//! anything reaches us), and [`interpret`] decides what each message means. The
//! messages are those of OpenSSH, sudo, util-linux, shadow-utils and Proxmox VE as
//! Debian 12/13 and Proxmox 8/9 write them.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use siem_schema::{Action, Category, Outcome, Severity};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::event::AgentEvent;
use crate::queue::Queue;

/// Programs whose messages matter. Newer OpenSSH logs logins as `sshd-session`.
const IDENTIFIERS: &[&str] = &[
    "sshd",
    "sshd-session",
    "sudo",
    "su",
    "pkexec",
    "login",
    "useradd",
    "userdel",
    "usermod",
    "groupadd",
    "gpasswd",
    "passwd",
    "chpasswd",
    "crontab",
    "pvedaemon",
    "pveproxy",
];

/// Groups that make a member an administrator, or as good as one: docker, lxd and
/// libvirt can all start something that runs as root.
const PRIVILEGED_GROUPS: &[&str] = &["sudo", "wheel", "admin", "root", "docker", "lxd", "libvirt"];

pub async fn run_journal(queue: Queue) {
    loop {
        if let Err(error) = follow_journal(&queue).await {
            tracing::warn!(%error, "cannot read the journal");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn follow_journal(queue: &Queue) -> anyhow::Result<()> {
    let mut args =
        vec!["--follow".to_owned(), "--output=json".into(), "--lines=0".into(), "--no-pager".into()];
    // Matches on the same field are alternatives; `+` starts another alternative.
    args.extend(IDENTIFIERS.iter().map(|id| format!("SYSLOG_IDENTIFIER={id}")));
    args.extend(["+".into(), "_TRANSPORT=kernel".into()]);
    let mut child = Command::new("journalctl")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let Some(output) = child.stdout.take() else { return Ok(()) };
    let mut lines = BufReader::new(output).lines();
    while let Some(line) = lines.next_line().await? {
        if let Ok(entry) = serde_json::from_str::<Value>(&line)
            && let Some(event) = interpret(&entry)
        {
            queue.push(event);
        }
    }
    let status = child.wait().await?;
    anyhow::bail!("journalctl stopped ({status}); is the agent in the systemd-journal group?")
}

/// One journal entry, as `journalctl --output=json` writes it.
pub fn interpret(entry: &Value) -> Option<AgentEvent> {
    let field = |name: &str| -> Option<String> {
        match entry.get(name)? {
            Value::String(text) => Some(text.clone()),
            // Messages that are not valid UTF-8 come as a list of bytes.
            Value::Array(bytes) => {
                let bytes: Vec<u8> = bytes.iter().filter_map(|b| u8::try_from(b.as_u64()?).ok()).collect();
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            _ => None,
        }
    };
    let message = field("MESSAGE")?;
    let text = message.trim();
    let identifier = field("SYSLOG_IDENTIFIER").unwrap_or_default();
    let mut event = if field("_TRANSPORT").as_deref() == Some("kernel") {
        // Both reach the collector through the kernel; an AppArmor denial is not a packet.
        apparmor(text).or_else(|| firewall(text))
    } else {
        match identifier.as_str() {
            "sshd" | "sshd-session" => crate::ssh::parse(text),
            "sudo" => crate::sudo::parse(text),
            "su" => su(text),
            "pkexec" => pkexec(text),
            "login" => console_login(text),
            "useradd" | "userdel" | "usermod" | "groupadd" | "gpasswd" | "passwd" | "chpasswd" => {
                account(text)
            }
            "crontab" => crontab(text),
            "pvedaemon" | "pveproxy" => proxmox(text),
            _ => None,
        }
    }?;
    if event.process.is_empty() {
        event.process = if identifier.is_empty() { "kernel".to_owned() } else { identifier };
    }
    // Microseconds since 1970, as text.
    if let Some(time) = field("__REALTIME_TIMESTAMP").and_then(|t| t.parse::<i64>().ok())
        && let Some(time) = DateTime::<Utc>::from_timestamp_micros(time)
    {
        event.time = time;
    }
    Some(event.field("original", text))
}

/// `FAILED SU (to root) anna on pts/0` and `(to root) anna on pts/0`
fn su(text: &str) -> Option<AgentEvent> {
    let (failed, rest) = match text.strip_prefix("FAILED SU ") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (target, rest) = rest.strip_prefix("(to ")?.split_once(") ")?;
    let user = rest.split_once(" on ").map_or(rest, |(user, _)| user);
    let (event_type, message) = if failed {
        ("su_failed", format!("{user} failed to become {target} with su"))
    } else {
        ("su_session", format!("{user} became {target} with su"))
    };
    let mut event = AgentEvent::new(Category::Authentication, event_type, message)
        .field("user", user)
        .field("target_user", target);
    (event.outcome, event.severity) =
        if failed { (Outcome::Failure, Severity::Medium) } else { (Outcome::Success, Severity::Low) };
    Some(event)
}

/// `FAILED LOGIN (1) on '/dev/tty1' FOR 'root', Authentication failure`
/// `ROOT LOGIN  on '/dev/tty1'`
fn console_login(text: &str) -> Option<AgentEvent> {
    if text.starts_with("FAILED LOGIN") {
        let user = text.split_once(" FOR '")?.1.split_once('\'')?.0;
        return Some(crate::ssh::login(Outcome::Failure, user, None, None, "console", ""));
    }
    if text.starts_with("ROOT LOGIN") {
        return Some(crate::ssh::login(Outcome::Success, "root", None, None, "console", ""));
    }
    None
}

/// `anna: Executing command [USER=root] [TTY=/dev/pts/0] [CWD=/home/anna] [COMMAND=/usr/bin/id]`
/// pkexec is a common way to run a command as root; PwnKit (CVE-2021-4034) abused it.
fn pkexec(text: &str) -> Option<AgentEvent> {
    let (user, rest) = text.split_once(": Executing command ")?;
    let bracket = |key: &str| rest.split_once(&format!("[{key}="))?.1.split_once(']').map(|(v, _)| v);
    let target = bracket("USER").unwrap_or("root");
    let command = bracket("COMMAND").unwrap_or("");
    let mut event = AgentEvent::new(
        Category::Authentication,
        "pkexec_command",
        format!("{user} ran a command as {target} with pkexec"),
    )
    .field("user", user)
    .field("target_user", target)
    .field("command", command);
    (event.outcome, event.severity) = (Outcome::Success, Severity::Low);
    Some(event)
}

/// `(anna) REPLACE (anna)` / `(anna) DELETE (anna)` — a scheduled job, a common way
/// to keep a foothold. LIST and the EDIT markers are left alone as noise.
fn crontab(text: &str) -> Option<AgentEvent> {
    let (actor, rest) = text.strip_prefix('(')?.split_once(") ")?;
    let (operation, target) = rest.split_once(" (")?;
    let target = target.trim_end_matches(')');
    let (event_type, verb, severity) = match operation {
        "REPLACE" => ("cron_job_changed", "edited the crontab of", Severity::Medium),
        "DELETE" => ("cron_job_removed", "removed the crontab of", Severity::Low),
        _ => return None,
    };
    let mut event = AgentEvent::new(Category::System, event_type, format!("{actor} {verb} {target}"))
        .field("user", actor)
        .field("target_user", target)
        .field("operation", operation);
    event.severity = severity;
    Some(event)
}

/// A kernel AppArmor denial:
/// `... apparmor="DENIED" operation="open" profile="/usr/bin/man" name="/etc/shadow" comm="man" ...`
fn apparmor(text: &str) -> Option<AgentEvent> {
    if !text.contains(r#"apparmor="DENIED""#) {
        return None;
    }
    let quoted = |key: &str| text.split_once(key)?.1.split_once('"').map(|(v, _)| v);
    let profile = quoted(r#"profile=""#).unwrap_or("?");
    let operation = quoted(r#"operation=""#).unwrap_or("");
    let name = quoted(r#"name=""#).unwrap_or("");
    let command = quoted(r#"comm=""#).unwrap_or("");
    let mut event = AgentEvent::new(
        Category::System,
        "apparmor_denied",
        format!("AppArmor blocked {profile}: {operation} {name}").trim_end().to_owned(),
    )
    .field("profile", profile)
    .field("operation", operation)
    .field("path", name)
    .field("command", command);
    event.action = Action::Blocked;
    event.severity = Severity::Low;
    Some(event)
}

/// useradd, userdel, usermod, gpasswd and passwd.
fn account(text: &str) -> Option<AgentEvent> {
    let quoted = |after: &str| Some(text.split_once(after)?.1.split_once('\'')?.0);
    if let Some(rest) = text.strip_prefix("new user: name=") {
        let user = rest.split(',').next()?;
        let mut event =
            AgentEvent::new(Category::Account, "user_created", format!("The account {user} was created"))
                .field("user", user);
        event.severity = Severity::Medium;
        return Some(event);
    }
    if text.starts_with("delete user '") {
        let user = quoted("delete user '")?;
        let mut event =
            AgentEvent::new(Category::Account, "user_deleted", format!("The account {user} was deleted"))
                .field("user", user);
        event.severity = Severity::Low;
        return Some(event);
    }
    // usermod: add 'anna' to group 'sudo'  (and "to shadow group", the same change again)
    // gpasswd: user anna added by root to group sudo
    let (user, group) = if text.starts_with("add '") && text.contains("' to group '") {
        (quoted("add '")?, quoted("to group '")?)
    } else if let Some(rest) = text.strip_prefix("user ")
        && rest.contains(" added by ")
    {
        let (user, rest) = rest.split_once(" added by ")?;
        (user, rest.split_once(" to group ")?.1.trim())
    } else if let Some(user) = text.split_once("password changed for ").map(|(_, user)| user.trim()) {
        let mut event = AgentEvent::new(
            Category::Account,
            "password_changed",
            format!("The password of {user} was changed"),
        )
        .field("user", user);
        event.severity = Severity::Low;
        return Some(event);
    } else {
        return None;
    };
    let privileged = PRIVILEGED_GROUPS.contains(&group);
    let mut event = AgentEvent::new(
        Category::Account,
        "user_added_to_group",
        format!("{user} was added to the group {group}"),
    )
    .field("user", user)
    .field("group", group)
    .field("privileged", privileged);
    event.severity = if privileged { Severity::High } else { Severity::Low };
    Some(event)
}

/// `authentication failure; rhost=::ffff:192.168.1.5 user=root@pam msg=Authentication failure`
/// `<root@pam> successful auth for user 'root@pam'`
/// `<root@pam> starting task UPID:pve:0001F2A4:012C5E8A:675F1234:qmstart:100:root@pam:`
fn proxmox(text: &str) -> Option<AgentEvent> {
    if let Some(rest) = text.strip_prefix("authentication failure;") {
        let value = |name: &str| {
            rest.split_whitespace().find_map(|w| w.strip_prefix(name)).map(|v| v.trim_end_matches(';'))
        };
        let user = value("user=").unwrap_or("?");
        let ip = value("rhost=").and_then(|ip| ip.parse::<IpAddr>().ok()).map(|ip| ip.to_canonical());
        return Some(crate::ssh::login(Outcome::Failure, user, ip, None, "Proxmox web", ""));
    }
    if text.contains(" successful auth for user '") {
        let user = text.split_once("successful auth for user '")?.1.split_once('\'')?.0;
        return Some(crate::ssh::login(Outcome::Success, user, None, None, "Proxmox web", ""));
    }
    let (actor, rest) = text.strip_prefix('<')?.split_once("> starting task UPID:")?;
    // node:pid:pstart:starttime:type:id:user:
    let mut parts = rest.split(':').skip(4);
    let (kind, id) = (parts.next()?, parts.next().unwrap_or_default());
    let (event_type, what) = match kind {
        "qmstart" => ("vm_started", "started VM"),
        "qmstop" => ("vm_stopped", "stopped VM"),
        "qmshutdown" => ("vm_stopped", "shut down VM"),
        "qmreboot" => ("vm_restarted", "restarted VM"),
        "qmcreate" => ("vm_created", "created VM"),
        "qmdestroy" => ("vm_deleted", "deleted VM"),
        "vzstart" => ("vm_started", "started container"),
        "vzstop" | "vzshutdown" => ("vm_stopped", "stopped container"),
        "vzcreate" => ("vm_created", "created container"),
        "vzdestroy" => ("vm_deleted", "deleted container"),
        "vncproxy" | "termproxy" | "vncshell" => ("console_opened", "opened the console of"),
        _ => return None,
    };
    let message = if id.is_empty() { format!("{actor} {what}") } else { format!("{actor} {what} {id}") };
    let mut event = AgentEvent::new(Category::System, event_type, message)
        .field("user", actor)
        .field("vmid", id)
        .field("task", kind);
    event.severity = if event_type == "vm_deleted" { Severity::Medium } else { Severity::Low };
    Some(event)
}

/// A packet that iptables or nftables logged:
/// `[UFW BLOCK] IN=eth0 OUT= MAC=... SRC=1.2.3.4 DST=10.0.0.5 ... PROTO=TCP SPT=4000 DPT=22 ...`
fn firewall(text: &str) -> Option<AgentEvent> {
    let (prefix, fields) = text.split_once("IN=")?;
    let fields = format!("IN={fields}");
    let value = |name: &str| fields.split_whitespace().find_map(|w| w.strip_prefix(name));
    let src = value("SRC=")?.parse::<IpAddr>().ok()?.to_canonical();
    let dst = value("DST=")?.parse::<IpAddr>().ok()?.to_canonical();
    let upper = prefix.to_ascii_uppercase();
    let (action, event_type) = if ["BLOCK", "DROP", "REJECT", "DENY"].iter().any(|w| upper.contains(w)) {
        (Action::Blocked, "firewall_blocked")
    } else if ["ALLOW", "ACCEPT", "PERMIT"].iter().any(|w| upper.contains(w)) {
        (Action::Allowed, "firewall_allowed")
    } else {
        (Action::None, "firewall")
    };
    let proto = value("PROTO=").unwrap_or("?");
    let port = value("DPT=").map(|p| format!(":{p}")).unwrap_or_default();
    let verb = match action {
        Action::Blocked => "blocked",
        Action::Allowed => "allowed",
        _ => "logged",
    };
    let mut event = AgentEvent::new(
        Category::Network,
        event_type,
        format!("Firewall {verb} {proto} {src} -> {dst}{port}"),
    )
    .field("src_ip", src)
    .field("dst_ip", dst)
    .field("src_port", value("SPT=").unwrap_or(""))
    .field("dst_port", value("DPT=").unwrap_or(""))
    .field("protocol", proto)
    .field("interface_in", value("IN=").unwrap_or(""))
    .field("rule", prefix.trim().trim_end_matches(':'));
    event.action = action;
    event.process = "kernel".to_owned();
    event.severity = if action == Action::Blocked { Severity::Low } else { Severity::Info };
    Some(event)
}

/// Follows /var/log/dpkg.log for programs installed or removed.
pub async fn run_packages(queue: Queue) {
    const PATH: &str = "/var/log/dpkg.log";
    let mut follower = crate::tail::Follower::new(PATH);
    loop {
        for line in follower.new_lines() {
            if let Some(event) = package(&line) {
                queue.push(event);
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// `2026-12-15 10:00:00 install nmap:amd64 <none> 7.94+git20230807.3be01efb1+dfsg-4`
/// `2026-12-15 10:05:00 remove nmap:amd64 7.94+git20230807.3be01efb1+dfsg-4 <none>`
pub fn package(line: &str) -> Option<AgentEvent> {
    let mut words = line.split_whitespace();
    let (_date, _time, action, name) = (words.next()?, words.next()?, words.next()?, words.next()?);
    let (old, new) = (words.next().unwrap_or("<none>"), words.next().unwrap_or("<none>"));
    let (event_type, version, verb) = match action {
        "install" => ("package_installed", new, "installed"),
        "remove" | "purge" => ("package_removed", old, "removed"),
        _ => return None,
    };
    let package = name.split(':').next().unwrap_or(name);
    let mut event = AgentEvent::new(Category::System, event_type, format!("{package} {version} was {verb}"))
        .field("package", package)
        .field("version", version);
    event.process = "dpkg".to_owned();
    event.severity = Severity::Low;
    Some(event)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(identifier: &str, message: &str) -> Option<AgentEvent> {
        interpret(&json!({
            "MESSAGE": message, "SYSLOG_IDENTIFIER": identifier, "_TRANSPORT": "syslog",
            "__REALTIME_TIMESTAMP": "1797336000123456"
        }))
    }
    fn get<'a>(event: &'a AgentEvent, name: &str) -> Option<&'a str> {
        event.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn ssh_logins() {
        let failed =
            event("sshd-session", "Failed password for root from 203.0.113.9 port 50022 ssh2").unwrap();
        assert_eq!((failed.event_type, failed.outcome), ("login_failed", Outcome::Failure));
        assert_eq!((get(&failed, "user"), get(&failed, "src_ip")), (Some("root"), Some("203.0.113.9")));
        assert_eq!(failed.time.timestamp_micros(), 1_797_336_000_123_456);

        let unknown = event("sshd", "Invalid user admin from ::ffff:198.51.100.4 port 4000").unwrap();
        assert_eq!((get(&unknown, "user"), get(&unknown, "src_ip")), (Some("admin"), Some("198.51.100.4")));
        assert_eq!(event("sshd", "Failed password for invalid user admin from 1.2.3.4 port 4 ssh2"), None);

        let ok = event("sshd", "Accepted publickey for anna from 10.0.0.9 port 51234 ssh2: ED25519 SHA256:x")
            .unwrap();
        assert_eq!((ok.event_type, get(&ok, "auth_method")), ("login_succeeded", Some("publickey")));
        assert_eq!(event("sshd", "Connection closed by 1.2.3.4 port 5 [preauth]"), None);
    }

    #[test]
    fn privilege_changes() {
        let failed = event("su", "FAILED SU (to root) anna on pts/0").unwrap();
        assert_eq!((failed.event_type, get(&failed, "target_user")), ("su_failed", Some("root")));
        assert_eq!(event("su", "(to root) anna on pts/0").unwrap().outcome, Outcome::Success);
        let sudo = event(
            "sudo",
            "anna : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
        );
        assert_eq!(sudo.unwrap().event_type, "sudo_failed");
        let console =
            event("login", "FAILED LOGIN (1) on '/dev/tty1' FOR 'root', Authentication failure").unwrap();
        assert_eq!((get(&console, "user"), get(&console, "method")), (Some("root"), Some("console")));
    }

    #[test]
    fn accounts_and_groups() {
        let new = event("useradd", "new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/0").unwrap();
        assert_eq!((new.event_type, get(&new, "user")), ("user_created", Some("backdoor")));
        let admin = event("usermod", "add 'backdoor' to group 'sudo'").unwrap();
        assert_eq!((get(&admin, "group"), get(&admin, "privileged")), (Some("sudo"), Some("true")));
        assert_eq!(admin.severity, Severity::High);
        let gpasswd = event("gpasswd", "user anna added by root to group docker").unwrap();
        assert_eq!((get(&gpasswd, "user"), get(&gpasswd, "privileged")), (Some("anna"), Some("true")));
        let normal = event("usermod", "add 'anna' to group 'audio'").unwrap();
        assert_eq!(get(&normal, "privileged"), Some("false"));
        assert_eq!(event("userdel", "delete user 'backdoor'").unwrap().event_type, "user_deleted");
        let passwd = event("passwd", "pam_unix(passwd:chauthtok): password changed for anna").unwrap();
        assert_eq!(get(&passwd, "user"), Some("anna"));
    }

    #[test]
    fn proxmox_logins_and_tasks() {
        let failed = event(
            "pvedaemon",
            "authentication failure; rhost=::ffff:192.168.1.50 user=root@pam msg=Authentication failure",
        )
        .unwrap();
        assert_eq!((get(&failed, "user"), get(&failed, "src_ip")), (Some("root@pam"), Some("192.168.1.50")));
        let ok = event("pvedaemon", "<root@pam> successful auth for user 'root@pam'").unwrap();
        assert_eq!(ok.outcome, Outcome::Success);
        let start = event(
            "pvedaemon",
            "<root@pam> starting task UPID:pve:0001F2A4:012C5E8A:675F1234:qmstart:100:root@pam:",
        )
        .unwrap();
        assert_eq!((start.event_type, get(&start, "vmid")), ("vm_started", Some("100")));
        assert_eq!(start.message, "root@pam started VM 100");
        assert_eq!(event("pvedaemon", "<root@pam> starting task UPID:pve:1:2:3:aptupdate::root@pam:"), None);
    }

    #[test]
    fn firewall_logs() {
        let blocked = interpret(&json!({
            "MESSAGE": "[UFW BLOCK] IN=eth0 OUT= MAC=00:11 SRC=203.0.113.9 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=4000 DPT=23 SYN",
            "_TRANSPORT": "kernel"
        }))
        .unwrap();
        assert_eq!((blocked.event_type, blocked.action), ("firewall_blocked", Action::Blocked));
        assert_eq!((get(&blocked, "dst_port"), get(&blocked, "rule")), (Some("23"), Some("[UFW BLOCK]")));
        let other = interpret(&json!({ "MESSAGE": "usb 1-1: new device", "_TRANSPORT": "kernel" }));
        assert_eq!(other, None);
    }

    #[test]
    fn binary_messages_and_junk() {
        let entry = json!({ "MESSAGE": [70, 65, 73, 76, 69, 68, 32, 83, 85, 32, 40, 116, 111, 32, 114, 111, 111, 116, 41, 32, 120], "SYSLOG_IDENTIFIER": "su" });
        assert_eq!(interpret(&entry).unwrap().event_type, "su_failed");
        for message in [
            "",
            "x",
            "Accepted",
            "Accepted password for",
            "new user: name=",
            "add '",
            "<",
            "authentication failure;",
        ] {
            for identifier in IDENTIFIERS {
                let _ = event(identifier, message);
            }
        }
        assert_eq!(interpret(&json!({ "MESSAGE": 5 })), None);
    }

    #[test]
    fn pkexec_crontab_apparmor() {
        let pk = event("pkexec", "anna: Executing command [USER=root] [TTY=/dev/pts/0] [CWD=/home/anna] [COMMAND=/usr/bin/id]").unwrap();
        assert_eq!((pk.event_type, get(&pk, "target_user")), ("pkexec_command", Some("root")));
        assert_eq!(get(&pk, "command"), Some("/usr/bin/id"));

        let cron = event("crontab", "(anna) REPLACE (anna)").unwrap();
        assert_eq!((cron.event_type, cron.severity), ("cron_job_changed", Severity::Medium));
        assert_eq!(get(&cron, "user"), Some("anna"));
        assert_eq!(event("crontab", "(root) LIST (root)"), None);
        assert_eq!(event("crontab", "(root) DELETE (root)").unwrap().event_type, "cron_job_removed");

        let denied = interpret(&json!({
            "MESSAGE": r#"audit: type=1400 audit(1734000000.1:9): apparmor="DENIED" operation="open" profile="/usr/bin/man" name="/etc/shadow" pid=123 comm="man" requested_mask="r" denied_mask="r""#,
            "_TRANSPORT": "kernel"
        }))
        .unwrap();
        assert_eq!((denied.event_type, denied.action), ("apparmor_denied", Action::Blocked));
        assert_eq!((get(&denied, "profile"), get(&denied, "path")), (Some("/usr/bin/man"), Some("/etc/shadow")));
        assert_eq!(get(&denied, "command"), Some("man"));
    }

    #[test]
    fn packages() {
        let installed = package("2026-12-15 10:00:00 install nmap:amd64 <none> 7.94+dfsg-4").unwrap();
        assert_eq!((installed.event_type, get(&installed, "package")), ("package_installed", Some("nmap")));
        assert_eq!(get(&installed, "version"), Some("7.94+dfsg-4"));
        let removed = package("2026-12-15 10:05:00 purge nmap:amd64 7.94+dfsg-4 <none>").unwrap();
        assert_eq!((removed.event_type, get(&removed, "version")), ("package_removed", Some("7.94+dfsg-4")));
        assert_eq!(package("2026-12-15 10:00:01 status installed nmap:amd64 7.94"), None);
        assert_eq!(package("garbage"), None);
    }
}
