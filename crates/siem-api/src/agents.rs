//! Installers for the agent, made on request with everything inside: the agent
//! for each processor, the CA to check the collector with, and the collector's
//! address. Nothing has to be downloaded on the computer being set up.
//!
//! Linux and macOS each get one shell script with the agent inside. Windows gets a
//! zip file with a small script beside the .exe: PowerShell takes minutes to read a
//! script with megabytes of data in it. The macOS binary is only present when it was
//! built on a Mac (see scripts/build-macos-agent.sh), so macOS is offered only then.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::IntoResponse;
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;

const LINUX: &str = include_str!("installers/linux.sh");
const MACOS: &str = include_str!("installers/macos.sh");
const WINDOWS: &str = include_str!("installers/windows.ps1");
/// Names in the collector's certificate that only work inside Docker.
const INTERNAL_NAMES: &[&str] = &["collector"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    /// Built agents: linux-x86_64/siem-agent, linux-aarch64/siem-agent,
    /// windows-x86_64/siem-agent.exe, and optionally macos/siem-agent (a universal
    /// binary added on a Mac by scripts/build-macos-agent.sh).
    pub dir: PathBuf,
    /// The CA the agent checks the collector against.
    pub ca_file: PathBuf,
    /// The collector's certificate: the names in it are the addresses an agent may use.
    pub collector_cert_file: PathBuf,
    /// Port of the collector's TLS listener, as devices see it.
    pub port: u16,
    /// The agent CA that signs per-device client certificates (agent sign-in).
    pub agent_ca_cert: PathBuf,
    pub agent_ca_key: PathBuf,
    /// File of revoked serials the collector reads. The API rewrites it on each revoke.
    pub revocation_file: PathBuf,
}

/// The agents, compressed once and kept: compressing 20 MB takes a moment.
#[derive(Default)]
pub struct Packed(OnceCell<Vec<(&'static str, Payload)>>);

struct Payload {
    base64: String,
    sha256: String,
    /// The file itself, for the zip file. Kept only for Windows.
    raw: Option<Vec<u8>>,
}

#[derive(Debug, Serialize)]
pub struct Info {
    /// Names and addresses the collector's certificate is valid for.
    servers: Vec<String>,
    port: u16,
    /// Which installers can be made.
    systems: Vec<&'static str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// `linux`, `macos` or `windows`.
    system: String,
    /// One of `Info::servers`.
    server: String,
    /// The name this device gets in the SIEM — the certificate's identity. The
    /// collector uses it as the device's host, so it cannot claim another's name.
    name: String,
}

pub async fn info(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<impl IntoResponse, ApiError> {
    user.require(Permission::ManageDevices)?;
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    let mut systems = Vec::new();
    // Advertise Linux when at least one supported Linux binary is available.
    // A server build may intentionally contain only the native architecture.
    if config.dir.join("linux-x86_64/siem-agent").exists()
        || config.dir.join("linux-aarch64/siem-agent").exists()
    {
        systems.push("linux");
    }
    // macOS binaries cannot be built in the Linux image; they are added by
    // scripts/build-macos-agent.sh on a Mac, so advertise macOS only when present.
    if config.dir.join("macos/siem-agent").exists() {
        systems.push("macos");
    }
    if config.dir.join("windows-x86_64/siem-agent.exe").exists() {
        systems.push("windows");
    }
    // Never cache: which agents are bundled and which names the certificate carries
    // can change between builds, so the browser must always ask.
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(Info { servers: servers(&config.collector_cert_file)?, port: config.port, systems }),
    ))
}

pub async fn installer(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    request: Result<Query<Request>, QueryRejection>,
) -> Result<impl IntoResponse, ApiError> {
    user.require(Permission::ManageDevices)?;
    let Query(request) = request.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    build_installer(&state, &request.system, &request.server, request.name.trim(), &user.username, &user.ip.to_string())
        .await
}

/// A one-time installer token from a curl install command (see `install_token`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenQuery {
    token: String,
}

/// Downloads an installer with a one-time token instead of a session, so an endpoint
/// can fetch it with curl. The token fixes the system, server and name, and is spent
/// on use.
pub async fn installer_with_token(
    State(state): State<Arc<AppState>>,
    ip: crate::auth::ClientIp,
    request: Result<Query<TokenQuery>, QueryRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Query(request) = request.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let hash: [u8; 32] = Sha256::digest(request.token.as_bytes()).into();
    let token = state.store.consume_install_token(hash).await?.ok_or_else(|| {
        ApiError::BadRequest("this install link is invalid or has expired; make a new one".to_owned())
    })?;
    build_installer(&state, &token.system, &token.server, &token.name, &token.created_by, &ip.0.to_string()).await
}

/// Validates the request, issues a per-device certificate, and builds the installer
/// for the chosen system. Shared by the session and token download handlers.
async fn build_installer(
    state: &Arc<AppState>,
    system: &str,
    server_name: &str,
    name: &str,
    issued_by: &str,
    ip: &str,
) -> Result<impl IntoResponse + use<>, ApiError> {
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    check_request(config, system, server_name, name)?;
    let (template, file_name, content_type) = match system {
        "linux" => (LINUX, "install-drix-agent.sh", "text/x-shellscript; charset=utf-8"),
        "macos" => (MACOS, "install-drix-agent-macos.sh", "text/x-shellscript; charset=utf-8"),
        "windows" => (WINDOWS, "drix-agent-windows.zip", "application/zip"),
        _ => return Err(ApiError::BadRequest("system must be linux, macos or windows".to_owned())),
    };
    // Sign a per-device certificate and record it; the installer bundles it, and the
    // agent presents it so the collector knows the device is enrolled.
    let device = crate::signing::issue(&config.agent_ca_cert, &config.agent_ca_key, name)
        .map_err(|e| ApiError::Internal(e.context("issuing the agent certificate")))?;
    // A per-device key that protects the local `--uninstall`: the operator reads it
    // off the Devices page, the endpoint keeps only a salted hash. Remote uninstall
    // does not use it (the signed command authorises that).
    let uninstall_key = random_hex(16);
    let uninstall_salt = random_hex(8);
    let uninstall_hash = sha256_hex(&format!("{uninstall_salt}:{uninstall_key}"));
    state.store.record_agent_cert(&device.serial, name, issued_by, Some(&uninstall_key)).await?;
    // The public key the agent verifies SIEM commands against (e.g. remote uninstall).
    let command_pubkey = crate::commands::public_key_hex(&crate::commands::signing_key(&state.store).await?);
    let detail = json!({ "system": system, "server": server_name, "name": name, "serial": device.serial });
    state.store.audit(issued_by, ip, "agent.enroll", "success", detail).await?;

    let packed = state.packed.0.get_or_try_init(|| pack(config.dir.clone())).await?;
    let ca = std::fs::read_to_string(&config.ca_file).map_err(anyhow::Error::from)?;
    let server = if server_name.contains(':') {
        format!("[{}]:{}", server_name, config.port)
    } else {
        format!("{}:{}", server_name, config.port)
    };
    let mut script = template
        .replace("{{GENERATED}}", &Utc::now().format("%Y-%m-%d %H:%M UTC").to_string())
        .replace("{{SERVER}}", &server)
        .replace("{{NAME}}", name)
        .replace("{{CA}}", ca.trim())
        .replace("{{DEVICE_CERT}}", device.cert_pem.trim())
        .replace("{{DEVICE_KEY}}", device.key_pem.trim())
        .replace("{{SERIAL}}", &device.serial)
        .replace("{{COMMAND_PUBKEY}}", &command_pubkey)
        .replace("{{UNINSTALL_SALT}}", &uninstall_salt)
        .replace("{{UNINSTALL_HASH}}", &uninstall_hash);
    for (name, payload) in packed {
        script = script
            .replace(&format!("{{{{AGENT_{name}}}}}"), &payload.base64)
            .replace(&format!("{{{{SHA256_{name}}}}}"), &payload.sha256);
    }
    let body = if system == "windows" {
        // PowerShell reads a script without a byte order mark as the local code page.
        script.insert(0, '\u{feff}');
        let script = script.replace('\n', "\r\n");
        let exe = packed.iter().find(|(name, _)| *name == "WINDOWS").and_then(|(_, p)| p.raw.clone());
        let exe = exe.ok_or_else(|| anyhow::anyhow!("no Windows agent"))?;
        windows_zip(&script, &exe, &server, &device)?
    } else {
        script.into_bytes()
    };
    Ok((
        [
            (CONTENT_TYPE, content_type.to_owned()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"{file_name}\"")),
            (CACHE_CONTROL, "no-store".to_owned()),
        ],
        body,
    ))
}

fn windows_zip(
    script: &str,
    exe: &[u8],
    server: &str,
    device: &crate::signing::DeviceCert,
) -> anyhow::Result<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    let readme = format!(
        "Drix SIEM agent for Windows\r\n\r\n\
         1. Unpack this zip file (right-click, Extract All).\r\n\
         2. Open PowerShell as administrator in the unpacked folder.\r\n\
         3. Run: powershell -ExecutionPolicy Bypass -File .\\install-drix-agent.ps1\r\n\r\n\
         The agent sends this computer's security events to {server}. It includes this\r\n\
         computer's sign-in certificate and private key; keep the folder private.\r\n\
         To remove it, run the same command with -Uninstall at the end.\r\n"
    );
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    // The agent certificate and key travel as files beside the script; the installer
    // moves them into a protected folder.
    for (name, bytes) in [
        ("install-drix-agent.ps1", script.as_bytes()),
        ("drix-agent.exe", exe),
        ("drix-agent.crt", device.cert_pem.as_bytes()),
        ("drix-agent.key", device.key_pem.as_bytes()),
        ("README.txt", readme.as_bytes()),
    ] {
        zip.start_file(name, options)?;
        zip.write_all(bytes)?;
    }
    Ok(zip.finish()?.into_inner())
}

/// Lists the issued agent certificates, newest first.
pub async fn certs(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<Json<Vec<CertRow>>, ApiError> {
    user.require(crate::perm::Permission::ManageDevices)?;
    reconcile_agent_commands(&state).await?;
    let rows = state.store.agent_certs().await?.into_iter().map(CertRow::from).collect();
    Ok(Json(rows))
}

/// Clears the commands agents have reported finishing, so the dashboard shows the
/// result instead of a request that hangs: an uninstall is marked confirmed, and an
/// update's command (which carries the whole new binary) is dropped so it stops being
/// relayed. Safe to call on every read of the certificate list — it acts only on a
/// still-pending command the agent has acknowledged, and rewrites the relayed files
/// only when one lands.
async fn reconcile_agent_commands(state: &Arc<AppState>) -> Result<(), ApiError> {
    #[derive(Debug, Deserialize)]
    struct Ack {
        serial: String,
        command: String,
        at_ms: i64,
    }
    // The agent sends an `agent_command` event when it finishes a command, tagged with
    // its certificate serial and the command name.
    let sql = "SELECT attributes['serial'] AS serial,
                      attributes['command'] AS command,
                      toUnixTimestamp64Milli(max(timestamp)) AS at_ms
               FROM siem.events
               WHERE event_type = 'agent_command'
                 AND outcome = 'success'
                 AND attributes['serial'] != ''
                 AND attributes['command'] IN ('uninstall', 'update')
                 AND timestamp > now() - INTERVAL 90 DAY
               GROUP BY serial, command";
    let acks: Vec<Ack> = state.clickhouse.select(sql, &[]).await?;
    // Latest success, in seconds, per (serial, command).
    let mut ack_at: std::collections::HashMap<(String, String), i64> = std::collections::HashMap::new();
    for ack in acks {
        ack_at.insert((ack.serial, ack.command), ack.at_ms / 1000);
    }
    let pending = state.store.agent_commands().await?;
    let mut landed = false;
    for (serial, kind, _arg, issued_at) in &pending {
        if kind != crate::commands::UNINSTALL && kind != crate::commands::UPDATE {
            continue;
        }
        // Only act when the agent acknowledged this command (or a newer one of the same
        // kind), never a stale ack from an earlier round that a re-issue has replaced.
        let Some(&at) = ack_at.get(&(serial.clone(), kind.clone())) else { continue };
        if at < *issued_at {
            continue;
        }
        if kind == crate::commands::UNINSTALL {
            let when = chrono::DateTime::from_timestamp(at, 0).unwrap_or_else(chrono::Utc::now);
            state.store.confirm_uninstall(serial, when).await?;
        }
        state.store.clear_agent_command(serial).await?;
        landed = true;
    }
    if landed && let Some(config) = state.agents.as_ref() {
        let key = crate::commands::signing_key(&state.store).await?;
        let dir = crate::commands::command_dir(&config.revocation_file);
        crate::commands::write_command_files(&state.store, &dir, &key, Some(&config.dir)).await?;
    }
    Ok(())
}

/// Revokes a certificate and rewrites the file the collector reads.
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(crate::perm::Permission::ManageDevices)?;
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    if !state.store.revoke_agent_cert(&serial, &user.username).await? {
        return Err(ApiError::NotFound);
    }
    write_revocation_file(&state.store, &config.revocation_file).await?;
    state
        .store
        .audit(&user.username, &user.ip.to_string(), "agent.revoke", "success", json!({ "serial": serial }))
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// The body of an uninstall request: an optional reason the operator records, shown on
/// the device afterwards so it is clear why the agent was removed.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UninstallRequest {
    reason: String,
}

/// The longest uninstall reason we store; plenty for a line of context.
const MAX_REASON: usize = 500;

/// Tells an agent to uninstall itself from its machine. Queues a signed command the
/// collector relays over the agent's connection, records the reason and who asked, and
/// revokes the certificate so an offline machine cannot send logs if it comes back
/// before it is removed. The agent reports back when it is done (see [`certs`]).
pub async fn uninstall(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
    request: Result<Json<UninstallRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(crate::perm::Permission::ManageDevices)?;
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    // A missing or empty body simply means no reason was given.
    let reason = request.map(|Json(r)| r.reason).unwrap_or_default();
    let reason = reason.trim();
    if reason.len() > MAX_REASON {
        return Err(ApiError::BadRequest(format!("a reason is at most {MAX_REASON} characters")));
    }
    if !state.store.queue_agent_command(&serial, crate::commands::UNINSTALL, "", &user.username).await? {
        return Err(ApiError::NotFound);
    }
    state.store.record_uninstall_request(&serial, &user.username, reason).await?;
    // Revoke as well; it may already be revoked, which is fine.
    state.store.revoke_agent_cert(&serial, &user.username).await?;
    write_revocation_file(&state.store, &config.revocation_file).await?;
    let key = crate::commands::signing_key(&state.store).await?;
    let dir = crate::commands::command_dir(&config.revocation_file);
    crate::commands::write_command_files(&state.store, &dir, &key, Some(&config.dir)).await?;
    state
        .store
        .audit(
            &user.username,
            &user.ip.to_string(),
            "agent.uninstall",
            "success",
            json!({ "serial": serial, "reason": reason }),
        )
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// Clears a pending uninstall command (before the agent has acted on it), e.g. if it
/// was issued by mistake. The certificate stays revoked; re-enable it by re-enrolling.
pub async fn cancel_command(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(crate::perm::Permission::ManageDevices)?;
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    if !state.store.clear_agent_command(&serial).await? {
        return Err(ApiError::NotFound);
    }
    let key = crate::commands::signing_key(&state.store).await?;
    let dir = crate::commands::command_dir(&config.revocation_file);
    crate::commands::write_command_files(&state.store, &dir, &key, Some(&config.dir)).await?;
    state
        .store
        .audit(&user.username, &user.ip.to_string(), "agent.cancel_command", "success", json!({ "serial": serial }))
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// The body of a kill request: which process to end on the agent's machine.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillRequest {
    pid: u32,
}

/// Tells an agent to kill a process by PID over its live connection. The agent acts
/// only on a fresh command and never twice on the same one, so a reused PID is not
/// killed by a stale command.
pub async fn kill(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
    request: Result<Json<KillRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(Permission::ManageDevices)?;
    let Json(request) = request.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let pid = request.pid.to_string();
    queue_response(
        &state,
        &user,
        &serial,
        crate::commands::KILL,
        &pid,
        "agent.kill",
        json!({ "serial": serial, "pid": request.pid }),
    )
    .await
}

/// Tells an agent to cut its machine off the network, leaving only the SIEM reachable.
/// The agent sets a timer to lift this automatically if it is not renewed, so a
/// mistake cannot strand the machine.
pub async fn isolate(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(Permission::ManageDevices)?;
    queue_response(
        &state,
        &user,
        &serial,
        crate::commands::ISOLATE,
        "",
        "agent.isolate",
        json!({ "serial": serial }),
    )
    .await
}

/// Tells an agent to restore normal networking after an isolate.
pub async fn unisolate(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(Permission::ManageDevices)?;
    queue_response(
        &state,
        &user,
        &serial,
        crate::commands::UNISOLATE,
        "",
        "agent.unisolate",
        json!({ "serial": serial }),
    )
    .await
}

/// Tells an agent to replace its own binary with the latest build. The new binary is
/// embedded in the signed command (its sha256 is what the signature covers) and the
/// agent checks the bytes against that hash before swapping and restarting. Refused
/// when the agent has not reported its platform yet, when no binary is available for
/// that platform, or when the agent is already on the latest build.
pub async fn update(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    user.require(Permission::ManageDevices)?;
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    let name = state.store.agent_cert_name(&serial).await?.ok_or(ApiError::NotFound)?;
    let Some((platform, running)) = reported_build(&state, &name).await? else {
        return Err(ApiError::BadRequest(
            "the agent has not reported its platform yet; try again after it checks in".to_owned(),
        ));
    };
    let hashes = crate::agents::current_binary_hashes(&state).await.ok_or(ApiError::NotFound)?;
    let Some(target) = hashes.get(platform.as_str()) else {
        return Err(ApiError::BadRequest(format!("no agent binary is available for {platform}")));
    };
    if target == &running {
        return Err(ApiError::BadRequest("the agent is already on the latest build".to_owned()));
    }
    if !state.store.queue_agent_command(&serial, crate::commands::UPDATE, target, &user.username).await? {
        return Err(ApiError::NotFound);
    }
    let key = crate::commands::signing_key(&state.store).await?;
    let dir = crate::commands::command_dir(&config.revocation_file);
    crate::commands::write_command_files(&state.store, &dir, &key, Some(&config.dir)).await?;
    state
        .store
        .audit(
            &user.username,
            &user.ip.to_string(),
            "agent.update",
            "success",
            json!({ "serial": serial, "from": running, "to": target }),
        )
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// The platform and running build (binary hash) an agent last reported, by device name.
/// None when it has not reported a version recently.
async fn reported_build(state: &Arc<AppState>, host: &str) -> Result<Option<(String, String)>, ApiError> {
    #[derive(Debug, Deserialize)]
    struct Reported {
        platform: String,
        version: String,
    }
    let sql = "SELECT argMax(attributes['agent_platform'], ingested_at) AS platform,
            argMax(attributes['agent_version'], ingested_at) AS version
        FROM siem.events
        WHERE host = {host:String}
            AND event_type IN ('agent_started', 'agent_alive')
            AND attributes['agent_version'] != ''
            AND ingested_at > now() - INTERVAL 7 DAY";
    let rows: Vec<Reported> = state.clickhouse.select(sql, &[("host", host.to_owned())]).await?;
    Ok(rows
        .into_iter()
        .next()
        .filter(|r| !r.platform.is_empty() && !r.version.is_empty())
        .map(|r| (r.platform, r.version)))
}

/// Queues a response command for an agent, rewrites the files the collector relays,
/// and records it in the audit log. Shared by kill, isolate and unisolate.
async fn queue_response(
    state: &Arc<AppState>,
    user: &CurrentUser,
    serial: &str,
    kind: &str,
    arg: &str,
    action: &'static str,
    detail: serde_json::Value,
) -> Result<axum::http::StatusCode, ApiError> {
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    if !state.store.queue_agent_command(serial, kind, arg, &user.username).await? {
        return Err(ApiError::NotFound);
    }
    let key = crate::commands::signing_key(&state.store).await?;
    let dir = crate::commands::command_dir(&config.revocation_file);
    crate::commands::write_command_files(&state.store, &dir, &key, Some(&config.dir)).await?;
    state.store.audit(&user.username, &user.ip.to_string(), action, "success", detail).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// Checks a system/server/name against the collector certificate and the name rules,
/// and that the chosen agent is actually available. Shared by the download and the
/// install-token handlers.
fn check_request(config: &AgentsConfig, system: &str, server: &str, name: &str) -> Result<(), ApiError> {
    // Only a name from the certificate: the agent could not verify any other, and the
    // name ends up inside a script.
    if !servers(&config.collector_cert_file)?.contains(&server.to_owned()) {
        return Err(ApiError::BadRequest("the collector's certificate does not contain that name".to_owned()));
    }
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
    {
        return Err(ApiError::BadRequest("a device name is 1-64 letters, digits, '-', '.' or '_'".to_owned()));
    }
    if !matches!(system, "linux" | "macos" | "windows") {
        return Err(ApiError::BadRequest("system must be linux, macos or windows".to_owned()));
    }
    // The macOS binary is optional (it has to be built on a Mac); without it the
    // script would have an empty payload, so refuse rather than hand one out.
    if system == "macos" && !config.dir.join("macos/siem-agent").exists() {
        return Err(ApiError::BadRequest(
            "no macOS agent is available; build it on a Mac with scripts/build-macos-agent.sh".to_owned(),
        ));
    }
    Ok(())
}

/// How long a one-time install token is valid.
const INSTALL_TOKEN_TTL: chrono::Duration = chrono::Duration::minutes(15);

#[derive(Serialize)]
pub struct InstallCommand {
    /// The token to put in the curl URL.
    token: String,
    /// When it stops working (RFC 3339).
    #[serde(serialize_with = "rfc3339")]
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Mints a one-time, short-lived token so an endpoint can download its installer with
/// curl instead of the browser. The token fixes the system, server and name.
pub async fn install_token(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    request: Result<Json<Request>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<InstallCommand>, ApiError> {
    user.require(Permission::ManageDevices)?;
    let Json(request) = request.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let config = state.agents.as_ref().ok_or(ApiError::NotFound)?;
    let name = request.name.trim();
    check_request(config, &request.system, &request.server, name)?;
    // A long random token; only its hash is stored, so a copy of the database holds
    // nothing that can download an installer.
    let token = random_hex(32);
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let expires_at = Utc::now() + INSTALL_TOKEN_TTL;
    state
        .store
        .create_install_token(hash, &request.system, &request.server, name, &user.username, expires_at.timestamp())
        .await?;
    state
        .store
        .audit(
            &user.username,
            &user.ip.to_string(),
            "agent.install_token",
            "success",
            json!({ "system": request.system, "server": request.server, "name": name }),
        )
        .await?;
    Ok(Json(InstallCommand { token, expires_at }))
}

/// A hex string of `bytes` random bytes.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    // getrandom only fails if the OS has no randomness source, which does not happen
    // in practice; fall back to an empty string, which just means no key is set.
    if getrandom::fill(&mut buf).is_err() {
        return String::new();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lower-case hex SHA-256 of a string.
fn sha256_hex(input: &str) -> String {
    Sha256::digest(input.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize)]
pub struct CertRow {
    serial: String,
    name: String,
    #[serde(serialize_with = "rfc3339")]
    issued_at: chrono::DateTime<chrono::Utc>,
    issued_by: String,
    revoked: bool,
    #[serde(serialize_with = "rfc3339_opt")]
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_by: Option<String>,
    /// The device's uninstall key, for the local `--uninstall`. None on old devices.
    uninstall_key: Option<String>,
    /// The command waiting for this agent ("uninstall"), if any.
    pending_command: Option<String>,
    /// The agent's lifecycle state: `active`, `uninstalling` (asked, not yet confirmed),
    /// `uninstalled` (the agent reported back) or `revoked`.
    status: &'static str,
    /// Why it was uninstalled, who asked, when, and when the agent confirmed. All None
    /// until an uninstall is requested.
    uninstall_reason: Option<String>,
    uninstall_requested_by: Option<String>,
    #[serde(serialize_with = "rfc3339_opt")]
    uninstall_requested_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(serialize_with = "rfc3339_opt")]
    uninstall_confirmed_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The agent's lifecycle state. A requested-but-unconfirmed uninstall shows as
/// `uninstalling` even though the certificate is already revoked, because that is the
/// more useful thing to see; a plain revoke (no uninstall) shows as `revoked`.
fn agent_status(c: &crate::store::AgentCert) -> &'static str {
    if c.uninstall_confirmed_at.is_some() {
        "uninstalled"
    } else if c.pending_command.as_deref() == Some("uninstall") {
        "uninstalling"
    } else if c.revoked_at.is_some() {
        "revoked"
    } else {
        "active"
    }
}

impl From<crate::store::AgentCert> for CertRow {
    fn from(c: crate::store::AgentCert) -> Self {
        let status = agent_status(&c);
        CertRow {
            serial: c.serial,
            name: c.name,
            issued_at: c.issued_at,
            issued_by: c.issued_by,
            revoked: c.revoked_at.is_some(),
            revoked_at: c.revoked_at,
            revoked_by: c.revoked_by,
            uninstall_key: c.uninstall_key,
            pending_command: c.pending_command,
            status,
            uninstall_reason: c.uninstall_reason,
            uninstall_requested_by: c.uninstall_requested_by,
            uninstall_requested_at: c.uninstall_requested_at,
            uninstall_confirmed_at: c.uninstall_confirmed_at,
        }
    }
}

fn rfc3339<S: serde::Serializer>(t: &chrono::DateTime<chrono::Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}
fn rfc3339_opt<S: serde::Serializer>(
    t: &Option<chrono::DateTime<chrono::Utc>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match t {
        Some(t) => rfc3339(t, s),
        None => s.serialize_none(),
    }
}

/// Writes the revoked serials (one per line) so the collector can read them. Called
/// on every revoke and once at startup.
pub async fn write_revocation_file(store: &crate::store::Store, path: &Path) -> Result<(), ApiError> {
    let serials = store.revoked_serials().await?;
    let body = serials.join("\n");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(anyhow::Error::from)?;
    }
    let tmp = path.with_extension("tmp");
    // Write-then-rename, so the collector never reads a half-written file.
    std::fs::write(&tmp, body).map_err(anyhow::Error::from)?;
    std::fs::rename(&tmp, path).map_err(anyhow::Error::from)?;
    Ok(())
}

/// The DNS names and IP addresses in a PEM certificate's subjectAltName.
fn servers(cert_file: &Path) -> Result<Vec<String>, ApiError> {
    use x509_parser::extensions::GeneralName;
    let pem = std::fs::read(cert_file).map_err(anyhow::Error::from)?;
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(&pem).map_err(|e| anyhow::anyhow!("collector certificate: {e}"))?;
    let cert = pem.parse_x509().map_err(|e| anyhow::anyhow!("collector certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            let text = match name {
                GeneralName::DNSName(dns) => (*dns).to_owned(),
                GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => <[u8; 4]>::try_from(*bytes)
                        .map(|b| std::net::IpAddr::from(b).to_string())
                        .unwrap_or_default(),
                    16 => <[u8; 16]>::try_from(*bytes)
                        .map(|b| std::net::IpAddr::from(b).to_string())
                        .unwrap_or_default(),
                    _ => continue,
                },
                _ => continue,
            };
            if !text.is_empty() && !INTERNAL_NAMES.contains(&text.as_str()) {
                names.push(text);
            }
        }
    }
    Ok(names)
}

/// The sha256 of each agent binary the SIEM currently has, keyed by the platform name
/// an agent reports ("linux-x86_64", "linux-aarch64", "macos", "windows-x86_64"). This
/// is the version an install or update would deliver, so the Devices page can tell
/// which agents are behind. Built once and cached with the packed installers. None when
/// agents are turned off.
pub async fn current_binary_hashes(
    state: &crate::app::AppState,
) -> Option<std::collections::HashMap<&'static str, String>> {
    let config = state.agents.as_ref()?;
    let packed = state.packed.0.get_or_try_init(|| pack(config.dir.clone())).await.ok()?;
    let mut out = std::collections::HashMap::new();
    for (name, payload) in packed {
        let key = match *name {
            "X86_64" => "linux-x86_64",
            "AARCH64" => "linux-aarch64",
            "MACOS" => "macos",
            "WINDOWS" => "windows-x86_64",
            _ => continue,
        };
        out.insert(key, payload.sha256.clone());
    }
    Some(out)
}

/// Compresses and encodes the agents, off the async threads.
async fn pack(dir: PathBuf) -> Result<Vec<(&'static str, Payload)>, ApiError> {
    let packed = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let mut out = Vec::new();
        for (name, path) in [
            ("X86_64", "linux-x86_64/siem-agent"),
            ("AARCH64", "linux-aarch64/siem-agent"),
            ("MACOS", "macos/siem-agent"),
            ("WINDOWS", "windows-x86_64/siem-agent.exe"),
        ] {
            let Ok(bytes) = std::fs::read(dir.join(path)) else { continue };
            let sha256 = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            gzip.write_all(&bytes)?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(gzip.finish()?);
            // Short lines: some editors and mail programs break on very long ones.
            let lines: Vec<&str> =
                encoded.as_bytes().chunks(76).filter_map(|chunk| std::str::from_utf8(chunk).ok()).collect();
            let raw = (name == "WINDOWS").then_some(bytes);
            out.push((name, Payload { base64: lines.join("\n"), sha256, raw }));
        }
        Ok(out)
    })
    .await
    .map_err(anyhow::Error::from)??;
    Ok(packed)
}
