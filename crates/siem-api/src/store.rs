//! SQLite storage for users, sessions, the audit log, and what people did with alerts.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

const SCHEMA: &str = "
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    -- A role is a named set of permissions, stored as a JSON array of permission
    -- names. Roles are presets only: an account's permissions are stored on the
    -- account itself (see users.permissions), and applying a preset just copies its
    -- permissions onto the account. Three roles are built in (kept in step with the
    -- code on every start) and cannot be edited or deleted.
    CREATE TABLE IF NOT EXISTS roles (
        id          INTEGER PRIMARY KEY,
        name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
        permissions TEXT NOT NULL,
        builtin     INTEGER NOT NULL DEFAULT 0
    ) STRICT;

    CREATE TABLE IF NOT EXISTS users (
        id            INTEGER PRIMARY KEY,
        username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        created_at    INTEGER NOT NULL,
        -- This account's own permissions, as a JSON array of permission names.
        -- Each account carries its own set; roles are only presets to fill it from.
        permissions   TEXT NOT NULL DEFAULT '[]'
    ) STRICT;

    -- Only a hash of the session token is stored, so a copy of this file does not
    -- contain anything that can be used as a login cookie.
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash BLOB PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        last_seen  INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS audit_log (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        at       INTEGER NOT NULL,
        username TEXT NOT NULL,
        ip       TEXT NOT NULL,
        action   TEXT NOT NULL,
        outcome  TEXT NOT NULL,
        detail   TEXT NOT NULL
    ) STRICT;

    -- Append-only, so a bug in our own code cannot rewrite history. (Someone with
    -- write access to the file still can; sending the log elsewhere solves that.)
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

    -- The alerts themselves are in ClickHouse. Here: status changes and notes, also
    -- append-only, so an alert's history shows who decided what and when.
    CREATE TABLE IF NOT EXISTS alert_activity (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT NOT NULL,
        at       INTEGER NOT NULL,
        username TEXT NOT NULL,
        -- The new status, or NULL when only a note was added.
        status   TEXT,
        note     TEXT NOT NULL
    ) STRICT;
    -- One row per agent certificate the SIEM has issued, for the Devices page and
    -- for revocation. The private key is never stored; it is only shipped once in the
    -- installer.
    CREATE TABLE IF NOT EXISTS agent_certs (
        serial     TEXT PRIMARY KEY,
        name       TEXT NOT NULL,
        issued_at  INTEGER NOT NULL,
        issued_by  TEXT NOT NULL,
        revoked_at INTEGER,
        revoked_by TEXT,
        -- The device's uninstall key, shown to operators so they can run the local
        -- `--uninstall` on the machine itself. Older rows (before this column) are NULL.
        uninstall_key TEXT,
        -- The uninstall lifecycle, so the dashboard can show why an agent was removed,
        -- by whom, and that the agent confirmed it. All NULL until an uninstall is asked
        -- for. uninstall_confirmed_at is filled in when the agent reports back.
        uninstall_reason       TEXT,
        uninstall_requested_at INTEGER,
        uninstall_requested_by TEXT,
        uninstall_confirmed_at INTEGER
    ) STRICT;
    CREATE INDEX IF NOT EXISTS agent_certs_by_name ON agent_certs (name);

    -- One row per agent that has a command waiting to be delivered. The command is
    -- relayed to the agent over its existing collector connection; see the commands
    -- module. Kinds: 'uninstall', 'kill' (arg = PID), 'isolate', 'unisolate'. The row
    -- stays until the operator clears it or replaces it with another; the agent guards
    -- against acting twice on the same command (by its issued_at and a freshness
    -- window), so re-delivery on reconnect is safe.
    CREATE TABLE IF NOT EXISTS agent_commands (
        serial    TEXT PRIMARY KEY REFERENCES agent_certs(serial) ON DELETE CASCADE,
        kind      TEXT NOT NULL,
        arg       TEXT NOT NULL DEFAULT '',
        issued_at INTEGER NOT NULL,
        issued_by TEXT NOT NULL
    ) STRICT;

    -- Short-lived, single-use tokens that let an endpoint download its installer with
    -- curl instead of the browser. Only a hash is stored, like session tokens. The
    -- system/server/name are fixed when the token is made, so the token downloads
    -- exactly one installer and nothing else.
    CREATE TABLE IF NOT EXISTS install_tokens (
        token_hash BLOB PRIMARY KEY,
        system     TEXT NOT NULL,
        server     TEXT NOT NULL,
        name       TEXT NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;

    -- Long-lived signing keys the SIEM holds, by name. 'agent_command' signs the
    -- commands sent to agents; agents verify with the matching public key baked into
    -- their installer. The secret is the 32-byte ed25519 seed.
    CREATE TABLE IF NOT EXISTS signing_keys (
        name   TEXT PRIMARY KEY,
        secret BLOB NOT NULL
    ) STRICT;

    CREATE INDEX IF NOT EXISTS alert_activity_by_alert ON alert_activity (alert_id, id);
    CREATE TRIGGER IF NOT EXISTS alert_activity_no_update BEFORE UPDATE ON alert_activity
        BEGIN SELECT RAISE(ABORT, 'alert_activity is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS alert_activity_no_delete BEFORE DELETE ON alert_activity
        BEGIN SELECT RAISE(ABORT, 'alert_activity is append-only'); END;
";

/// Sessions end after this long without a request...
const IDLE_SECONDS: i64 = 60 * 60;
/// ...and after this long in any case.
const ABSOLUTE_SECONDS: i64 = 12 * 60 * 60;

pub type TokenHash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
}

/// A role and the permissions it grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub id: i64,
    pub name: String,
    pub permissions: Vec<crate::perm::Permission>,
    /// Built-in roles cannot be edited or deleted.
    pub builtin: bool,
}

/// An account as shown on the management page.
#[derive(Debug, Clone)]
pub struct UserInfo {
    pub username: String,
    pub permissions: Vec<crate::perm::Permission>,
    pub created_at: DateTime<Utc>,
}

/// An issued agent certificate, for the Devices page and revocation.
#[derive(Debug, Clone)]
pub struct AgentCert {
    pub serial: String,
    pub name: String,
    pub issued_at: DateTime<Utc>,
    pub issued_by: String,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<String>,
    /// The device's uninstall key, for the local `--uninstall`. None on old rows.
    pub uninstall_key: Option<String>,
    /// The kind of command waiting for this agent, if any ("uninstall").
    pub pending_command: Option<String>,
    /// The uninstall lifecycle: the reason an operator gave, who asked and when, and
    /// when the agent confirmed it. All None until an uninstall is requested.
    pub uninstall_reason: Option<String>,
    pub uninstall_requested_at: Option<DateTime<Utc>>,
    pub uninstall_requested_by: Option<String>,
    pub uninstall_confirmed_at: Option<DateTime<Utc>>,
}

/// What a one-time installer token downloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallToken {
    pub system: String,
    pub server: String,
    pub name: String,
    /// The operator who made the token; recorded as the enroller.
    pub created_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub created_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// The session that is asking.
    pub current: bool,
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub username: String,
    pub ip: String,
    pub action: String,
    pub outcome: String,
    pub detail: String,
}

/// A status change or note on an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertActivity {
    pub at: DateTime<Utc>,
    pub username: String,
    pub status: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub limit: u32,
    pub before: Option<i64>,
    pub username: Option<String>,
    pub action: Option<String>,
}

impl AuditFilter {
    pub fn newest(limit: u32) -> Self {
        AuditFilter { limit, ..Self::default() }
    }
}

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let connection =
            Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::init(connection)
    }

    pub fn in_memory() -> anyhow::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(connection: Connection) -> anyhow::Result<Self> {
        connection.execute_batch(SCHEMA).context("creating database schema")?;
        Self::migrate_permissions(&connection).context("setting up permissions")?;
        Self::migrate_agent_certs(&connection).context("updating agent_certs")?;
        Self::migrate_agent_commands(&connection).context("updating agent_commands")?;
        Ok(Store(Arc::new(Mutex::new(connection))))
    }

    /// Adds the `arg` column to databases made before response commands (kill, which
    /// carries a PID). Older rows default to an empty argument.
    fn migrate_agent_commands(db: &Connection) -> rusqlite::Result<()> {
        let has_column = db
            .prepare("SELECT 1 FROM pragma_table_info('agent_commands') WHERE name = 'arg'")?
            .query_row([], |_| Ok(()))
            .optional()?
            .is_some();
        if !has_column {
            db.execute("ALTER TABLE agent_commands ADD COLUMN arg TEXT NOT NULL DEFAULT ''", [])?;
        }
        Ok(())
    }

    /// Adds the `uninstall_key` column to databases made before remote uninstall, and
    /// the uninstall-lifecycle columns to databases made before agents reported back.
    fn migrate_agent_certs(db: &Connection) -> rusqlite::Result<()> {
        for (name, kind) in [
            ("uninstall_key", "TEXT"),
            ("uninstall_reason", "TEXT"),
            ("uninstall_requested_at", "INTEGER"),
            ("uninstall_requested_by", "TEXT"),
            ("uninstall_confirmed_at", "INTEGER"),
        ] {
            let has_column = db
                .prepare("SELECT 1 FROM pragma_table_info('agent_certs') WHERE name = ?1")?
                .query_row([name], |_| Ok(()))
                .optional()?
                .is_some();
            if !has_column {
                db.execute(&format!("ALTER TABLE agent_certs ADD COLUMN {name} {kind}"), [])?;
            }
        }
        Ok(())
    }

    /// Keeps the built-in roles (now presets) in step with the code, and moves a
    /// database made before per-user permissions from one-role-per-account to an
    /// explicit permission set stored on each account.
    fn migrate_permissions(db: &Connection) -> rusqlite::Result<()> {
        for (name, perms) in crate::perm::builtin_roles() {
            db.execute(
                "INSERT INTO roles (name, permissions, builtin) VALUES (?1, ?2, 1)
                 ON CONFLICT(name) DO UPDATE SET permissions = ?2, builtin = 1",
                params![name, crate::perm::to_json(&perms)],
            )?;
        }
        let has_column = |name: &str| -> rusqlite::Result<bool> {
            Ok(db
                .prepare("SELECT 1 FROM pragma_table_info('users') WHERE name = ?1")?
                .query_row([name], |_| Ok(()))
                .optional()?
                .is_some())
        };
        // A database made before per-user permissions has no `permissions` column.
        // Add it, then fill each account's set once: from the role it used to hold,
        // or Administrator for accounts older than roles (they were effectively
        // admins). After this the `role_id` column, if present, is left untouched
        // and unused — permissions are read from the account from now on.
        if !has_column("permissions")? {
            db.execute("ALTER TABLE users ADD COLUMN permissions TEXT NOT NULL DEFAULT '[]'", [])?;
            if has_column("role_id")? {
                db.execute(
                    "UPDATE users SET permissions =
                         (SELECT permissions FROM roles WHERE roles.id = users.role_id)
                     WHERE role_id IS NOT NULL",
                    [],
                )?;
                db.execute(
                    "UPDATE users SET permissions = ?1 WHERE role_id IS NULL",
                    [crate::perm::to_json(&crate::perm::Permission::ALL.to_vec())],
                )?;
            } else {
                db.execute("UPDATE users SET permissions = ?1", [crate::perm::to_json(
                    &crate::perm::Permission::ALL.to_vec(),
                )])?;
            }
        }
        Ok(())
    }

    /// SQLite calls block, so they run outside the async worker threads.
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let connection = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let connection = connection.lock().unwrap_or_else(PoisonError::into_inner);
            f(&connection)
        })
        .await?
        .context("database error")
    }

    /// Creates an account with the given permissions. Fails if the username is taken.
    pub async fn add_user(
        &self,
        username: &str,
        password_hash: &str,
        perms: &[crate::perm::Permission],
    ) -> anyhow::Result<()> {
        let (username, hash, perms) = (username.to_owned(), password_hash.to_owned(), crate::perm::to_json(perms));
        self.run(move |db| {
            db.execute(
                "INSERT INTO users (username, password_hash, created_at, permissions) VALUES (?1, ?2, ?3, ?4)",
                params![username, hash, Utc::now().timestamp(), perms],
            )
        })
        .await
        .map(drop)
    }

    /// Every role, with the Administrator first.
    pub async fn roles(&self) -> anyhow::Result<Vec<Role>> {
        self.run(|db| {
            db.prepare("SELECT id, name, permissions, builtin FROM roles ORDER BY builtin DESC, name")?
                .query_map([], |row| {
                    Ok(Role {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        permissions: crate::perm::from_json(&row.get::<_, String>(2)?),
                        builtin: row.get::<_, i64>(3)? != 0,
                    })
                })?
                .collect()
        })
        .await
    }

    /// Creates a custom role. Fails if the name is taken.
    pub async fn create_role(&self, name: &str, perms: &[crate::perm::Permission]) -> anyhow::Result<()> {
        let (name, json) = (name.to_owned(), crate::perm::to_json(perms));
        self.run(move |db| {
            db.execute(
                "INSERT INTO roles (name, permissions, builtin) VALUES (?1, ?2, 0)",
                params![name, json],
            )
        })
        .await
        .map(drop)
    }

    /// Changes a custom role's name and permissions. Built-in roles are refused.
    /// Returns false if the role does not exist. The change applies to everyone with
    /// the role at once, because permissions are read per request.
    pub async fn update_role(
        &self,
        id: i64,
        name: &str,
        perms: &[crate::perm::Permission],
    ) -> anyhow::Result<bool> {
        let (name, json) = (name.to_owned(), crate::perm::to_json(perms));
        self.run(move |db| {
            Ok(db.execute(
                "UPDATE roles SET name = ?2, permissions = ?3 WHERE id = ?1 AND builtin = 0",
                params![id, name, json],
            )? == 1)
        })
        .await
    }

    /// Deletes a custom role (preset). Refuses a built-in role. Returns false if it
    /// does not exist. Presets are not assigned to anyone, so deleting one never
    /// changes any account's permissions.
    pub async fn delete_role(&self, id: i64) -> anyhow::Result<Result<bool, &'static str>> {
        self.run(move |db| {
            let builtin: Option<bool> = db
                .query_row("SELECT builtin FROM roles WHERE id = ?1", [id], |r| Ok(r.get::<_, i64>(0)? != 0))
                .optional()?;
            match builtin {
                None => return Ok(Ok(false)),
                Some(true) => return Ok(Err("a built-in role cannot be deleted")),
                Some(false) => {}
            }
            db.execute("DELETE FROM roles WHERE id = ?1", [id])?;
            Ok(Ok(true))
        })
        .await
    }

    pub async fn users(&self) -> anyhow::Result<Vec<UserInfo>> {
        self.run(|db| {
            db.prepare("SELECT username, permissions, created_at FROM users ORDER BY username")?
                .query_map([], |row| {
                    Ok(UserInfo {
                        username: row.get(0)?,
                        permissions: crate::perm::from_json(&row.get::<_, String>(1)?),
                        created_at: DateTime::from_timestamp(row.get(2)?, 0).unwrap_or_default(),
                    })
                })?
                .collect()
        })
        .await
    }

    /// Sets an account's permissions. Returns false if the user is unknown.
    pub async fn set_user_permissions(
        &self,
        username: &str,
        perms: &[crate::perm::Permission],
    ) -> anyhow::Result<bool> {
        let (username, perms) = (username.to_owned(), crate::perm::to_json(perms));
        self.run(move |db| {
            Ok(db.execute(
                "UPDATE users SET permissions = ?2 WHERE username = ?1",
                params![username, perms],
            )? == 1)
        })
        .await
    }

    /// Deletes an account and ends its sessions (cascade). Returns false if unknown.
    pub async fn delete_user(&self, username: &str) -> anyhow::Result<bool> {
        let username = username.to_owned();
        self.run(move |db| Ok(db.execute("DELETE FROM users WHERE username = ?1", [username])? == 1)).await
    }

    /// The permissions an account has. Empty if the user is unknown.
    pub async fn user_permissions(&self, username: &str) -> anyhow::Result<Vec<crate::perm::Permission>> {
        let username = username.to_owned();
        self.run(move |db| {
            let json: Option<String> = db
                .query_row("SELECT permissions FROM users WHERE username = ?1", [username], |row| row.get(0))
                .optional()?;
            Ok(json.map(|j| crate::perm::from_json(&j)).unwrap_or_default())
        })
        .await
    }

    /// Changes a password and ends the user's sessions, except `keep`: whoever knew
    /// the old password must not stay logged in. False if the user is unknown.
    pub async fn set_password(
        &self,
        username: &str,
        password_hash: &str,
        keep: Option<TokenHash>,
    ) -> anyhow::Result<bool> {
        let (username, hash) = (username.to_owned(), password_hash.to_owned());
        self.run(move |db| {
            let tx = db.unchecked_transaction()?;
            let changed = tx.execute(
                "UPDATE users SET password_hash = ?2 WHERE username = ?1",
                params![username, hash],
            )?;
            tx.execute(
                "DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?1)
                 AND token_hash IS NOT ?2",
                params![&username, keep],
            )?;
            tx.commit()?;
            Ok(changed == 1)
        })
        .await
    }

    pub async fn find_user(&self, username: &str) -> anyhow::Result<Option<User>> {
        let username = username.to_owned();
        self.run(move |db| {
            db.query_row(
                "SELECT id, username, password_hash FROM users WHERE username = ?1",
                [username],
                |row| Ok(User { id: row.get(0)?, username: row.get(1)?, password_hash: row.get(2)? }),
            )
            .optional()
        })
        .await
    }

    pub async fn usernames(&self) -> anyhow::Result<Vec<String>> {
        self.run(|db| {
            db.prepare("SELECT username FROM users ORDER BY username")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
    }

    pub async fn create_session(
        &self,
        token: TokenHash,
        user_id: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let now = now.timestamp();
        self.run(move |db| {
            db.execute(
                "DELETE FROM sessions WHERE last_seen <= ?1 OR created_at <= ?2",
                params![now - IDLE_SECONDS, now - ABSOLUTE_SECONDS],
            )?;
            db.execute("INSERT INTO sessions VALUES (?1, ?2, ?3, ?3)", params![token, user_id, now])
        })
        .await
        .map(drop)
    }

    /// The user behind a session token, if the session is still valid.
    pub async fn session_username(
        &self,
        token: TokenHash,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<String>> {
        let now = now.timestamp();
        self.run(move |db| {
            let username = db
                .query_row(
                    "SELECT username FROM sessions JOIN users ON users.id = user_id
                     WHERE token_hash = ?1 AND last_seen > ?2 AND sessions.created_at > ?3",
                    params![token, now - IDLE_SECONDS, now - ABSOLUTE_SECONDS],
                    |row| row.get(0),
                )
                .optional()?;
            if username.is_some() {
                // Once a minute is precise enough and avoids a write per request.
                db.execute(
                    "UPDATE sessions SET last_seen = ?2 WHERE token_hash = ?1 AND last_seen < ?2 - 60",
                    params![token, now],
                )?;
            }
            Ok(username)
        })
        .await
    }

    /// The user's valid sessions, most recently used first.
    pub async fn sessions(
        &self,
        username: &str,
        current: TokenHash,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<Session>> {
        let (username, now) = (username.to_owned(), now.timestamp());
        self.run(move |db| {
            db.prepare(
                "SELECT sessions.created_at, last_seen, token_hash = ?2
                 FROM sessions JOIN users ON users.id = user_id
                 WHERE username = ?1 AND last_seen > ?3 AND sessions.created_at > ?4
                 ORDER BY last_seen DESC",
            )?
            .query_map(params![username, current, now - IDLE_SECONDS, now - ABSOLUTE_SECONDS], |row| {
                Ok(Session {
                    created_at: DateTime::from_timestamp(row.get(0)?, 0).unwrap_or_default(),
                    last_seen: DateTime::from_timestamp(row.get(1)?, 0).unwrap_or_default(),
                    current: row.get(2)?,
                })
            })?
            .collect()
        })
        .await
    }

    /// Ends all of the user's sessions but one. Returns how many ended.
    pub async fn end_other_sessions(&self, username: &str, keep: TokenHash) -> anyhow::Result<usize> {
        let username = username.to_owned();
        self.run(move |db| {
            db.execute(
                "DELETE FROM sessions WHERE token_hash != ?2
                 AND user_id = (SELECT id FROM users WHERE username = ?1)",
                params![username, keep],
            )
        })
        .await
    }

    pub async fn delete_session(&self, token: TokenHash) -> anyhow::Result<()> {
        self.run(move |db| db.execute("DELETE FROM sessions WHERE token_hash = ?1", [token])).await.map(drop)
    }

    /// Records an action. Callers must treat an error as a failure of the action
    /// itself: what cannot be audited should not happen.
    pub async fn audit(
        &self,
        username: &str,
        ip: &str,
        action: &'static str,
        outcome: &'static str,
        detail: Value,
    ) -> anyhow::Result<()> {
        let (username, ip) = (username.to_owned(), ip.to_owned());
        self.run(move |db| {
            db.execute(
                "INSERT INTO audit_log (at, username, ip, action, outcome, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![Utc::now().timestamp_millis(), username, ip, action, outcome, detail.to_string()],
            )
        })
        .await
        .map(drop)
    }

    /// Newest first. Every filter is optional; `before` continues from an entry's id.
    pub async fn audit_entries(&self, filter: AuditFilter) -> anyhow::Result<Vec<AuditEntry>> {
        self.run(move |db| {
            db.prepare(
                "SELECT id, at, username, ip, action, outcome, detail FROM audit_log
                 WHERE (?2 IS NULL OR id < ?2) AND (?3 IS NULL OR username = ?3 COLLATE NOCASE)
                   AND (?4 IS NULL OR action = ?4)
                 ORDER BY id DESC LIMIT ?1",
            )?
            .query_map(params![filter.limit, filter.before, filter.username, filter.action], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    at: DateTime::from_timestamp_millis(row.get(1)?).unwrap_or_default(),
                    username: row.get(2)?,
                    ip: row.get(3)?,
                    action: row.get(4)?,
                    outcome: row.get(5)?,
                    detail: row.get(6)?,
                })
            })?
            .collect()
        })
        .await
    }

    pub async fn add_alert_activity(
        &self,
        alert_id: &str,
        username: &str,
        status: Option<&str>,
        note: &str,
    ) -> anyhow::Result<()> {
        let (alert_id, username) = (alert_id.to_owned(), username.to_owned());
        let (status, note) = (status.map(str::to_owned), note.to_owned());
        self.run(move |db| {
            db.execute(
                "INSERT INTO alert_activity (alert_id, at, username, status, note) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![alert_id, Utc::now().timestamp_millis(), username, status, note],
            )
        })
        .await
        .map(drop)
    }

    /// Oldest first.
    pub async fn alert_activity(&self, alert_id: &str) -> anyhow::Result<Vec<AlertActivity>> {
        let alert_id = alert_id.to_owned();
        self.run(move |db| {
            db.prepare(
                "SELECT at, username, status, note FROM alert_activity WHERE alert_id = ?1 ORDER BY id",
            )?
            .query_map(params![alert_id], |row| {
                Ok(AlertActivity {
                    at: DateTime::from_timestamp_millis(row.get(0)?).unwrap_or_default(),
                    username: row.get(1)?,
                    status: row.get(2)?,
                    note: row.get(3)?,
                })
            })?
            .collect()
        })
        .await
    }

    /// The latest status of every alert that has one, with who set it and when.
    pub async fn alert_statuses(&self) -> anyhow::Result<std::collections::HashMap<String, AlertActivity>> {
        self.run(|db| {
            db.prepare(
                "SELECT alert_id, at, username, status, note FROM alert_activity
                 WHERE id IN (SELECT max(id) FROM alert_activity WHERE status IS NOT NULL GROUP BY alert_id)",
            )?
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    AlertActivity {
                        at: DateTime::from_timestamp_millis(row.get(1)?).unwrap_or_default(),
                        username: row.get(2)?,
                        status: row.get(3)?,
                        note: row.get(4)?,
                    },
                ))
            })?
            .collect()
        })
        .await
    }

    pub async fn record_agent_cert(
        &self,
        serial: &str,
        name: &str,
        issued_by: &str,
        uninstall_key: Option<&str>,
    ) -> anyhow::Result<()> {
        let (serial, name, by) = (serial.to_owned(), name.to_owned(), issued_by.to_owned());
        let key = uninstall_key.map(str::to_owned);
        self.run(move |db| {
            db.execute(
                "INSERT INTO agent_certs (serial, name, issued_at, issued_by, uninstall_key)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![serial, name, Utc::now().timestamp(), by, key],
            )
        })
        .await
        .map(drop)
    }

    /// Every issued certificate, newest first, each with its pending command if any.
    pub async fn agent_certs(&self) -> anyhow::Result<Vec<AgentCert>> {
        self.run(|db| {
            db.prepare(
                "SELECT c.serial, c.name, c.issued_at, c.issued_by, c.revoked_at, c.revoked_by,
                        c.uninstall_key, q.kind,
                        c.uninstall_reason, c.uninstall_requested_at, c.uninstall_requested_by,
                        c.uninstall_confirmed_at
                 FROM agent_certs c
                 LEFT JOIN agent_commands q ON q.serial = c.serial
                 ORDER BY c.issued_at DESC",
            )?
            .query_map([], |row| {
                let seconds = |i: usize| -> rusqlite::Result<Option<DateTime<Utc>>> {
                    Ok(row.get::<_, Option<i64>>(i)?.and_then(|t| DateTime::from_timestamp(t, 0)))
                };
                Ok(AgentCert {
                    serial: row.get(0)?,
                    name: row.get(1)?,
                    issued_at: DateTime::from_timestamp(row.get(2)?, 0).unwrap_or_default(),
                    issued_by: row.get(3)?,
                    revoked_at: seconds(4)?,
                    revoked_by: row.get(5)?,
                    uninstall_key: row.get(6)?,
                    pending_command: row.get(7)?,
                    uninstall_reason: row.get(8)?,
                    uninstall_requested_at: seconds(9)?,
                    uninstall_requested_by: row.get(10)?,
                    uninstall_confirmed_at: seconds(11)?,
                })
            })?
            .collect()
        })
        .await
    }

    /// Records that an operator asked this agent to uninstall, with the reason they
    /// gave, so the dashboard can show why and by whom. Clears any earlier confirmation
    /// (a re-request starts the lifecycle again). Returns false if the serial is unknown.
    pub async fn record_uninstall_request(
        &self,
        serial: &str,
        by: &str,
        reason: &str,
    ) -> anyhow::Result<bool> {
        let (serial, by, reason) = (serial.to_owned(), by.to_owned(), reason.to_owned());
        self.run(move |db| {
            let changed = db.execute(
                "UPDATE agent_certs
                 SET uninstall_reason = ?2, uninstall_requested_by = ?3,
                     uninstall_requested_at = ?4, uninstall_confirmed_at = NULL
                 WHERE serial = ?1",
                params![serial, reason, by, Utc::now().timestamp()],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    /// Marks an agent's uninstall as confirmed by the agent, at the time it reported.
    /// Only takes effect once, and only if an uninstall was actually requested, so a
    /// stale report cannot mark a device uninstalled. Returns true if it set the time.
    pub async fn confirm_uninstall(&self, serial: &str, at: DateTime<Utc>) -> anyhow::Result<bool> {
        let serial = serial.to_owned();
        self.run(move |db| {
            let changed = db.execute(
                "UPDATE agent_certs SET uninstall_confirmed_at = ?2
                 WHERE serial = ?1 AND uninstall_requested_at IS NOT NULL
                   AND uninstall_confirmed_at IS NULL",
                params![serial, at.timestamp()],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    /// The device name on a certificate (the host the agent reports as), or None if the
    /// serial is unknown.
    pub async fn agent_cert_name(&self, serial: &str) -> anyhow::Result<Option<String>> {
        let serial = serial.to_owned();
        self.run(move |db| {
            db.query_row("SELECT name FROM agent_certs WHERE serial = ?1", [serial], |row| row.get(0))
                .optional()
        })
        .await
    }

    /// Queues a command for an agent. Replaces any command already waiting for it.
    /// `arg` carries the command's parameter (the PID for `kill`, empty otherwise).
    /// Returns false if the serial is unknown.
    pub async fn queue_agent_command(
        &self,
        serial: &str,
        kind: &str,
        arg: &str,
        by: &str,
    ) -> anyhow::Result<bool> {
        let (serial, kind, arg, by) = (serial.to_owned(), kind.to_owned(), arg.to_owned(), by.to_owned());
        self.run(move |db| {
            // The foreign key makes this fail if the serial is unknown.
            let changed = db.execute(
                "INSERT INTO agent_commands (serial, kind, arg, issued_at, issued_by) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(serial) DO UPDATE SET kind = ?2, arg = ?3, issued_at = ?4, issued_by = ?5",
                params![serial, kind, arg, Utc::now().timestamp(), by],
            );
            match changed {
                Ok(_) => Ok(true),
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        })
        .await
    }

    /// Clears an agent's waiting command. Returns false if there was none.
    pub async fn clear_agent_command(&self, serial: &str) -> anyhow::Result<bool> {
        let serial = serial.to_owned();
        self.run(move |db| {
            Ok(db.execute("DELETE FROM agent_commands WHERE serial = ?1", [serial])? == 1)
        })
        .await
    }

    /// Every waiting command, as (serial, kind, arg, issued_at). For the command files
    /// the collector relays.
    pub async fn agent_commands(&self) -> anyhow::Result<Vec<(String, String, String, i64)>> {
        self.run(|db| {
            db.prepare("SELECT serial, kind, arg, issued_at FROM agent_commands ORDER BY serial")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))?
                .collect()
        })
        .await
    }

    /// Stores a one-time installer token (only its hash), replacing any token with
    /// the same hash, and clears expired ones while here.
    pub async fn create_install_token(
        &self,
        token_hash: [u8; 32],
        system: &str,
        server: &str,
        name: &str,
        created_by: &str,
        expires_at: i64,
    ) -> anyhow::Result<()> {
        let (system, server, name, by) =
            (system.to_owned(), server.to_owned(), name.to_owned(), created_by.to_owned());
        self.run(move |db| {
            db.execute("DELETE FROM install_tokens WHERE expires_at < ?1", [Utc::now().timestamp()])?;
            db.execute(
                "INSERT OR REPLACE INTO install_tokens
                    (token_hash, system, server, name, created_by, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![token_hash.as_slice(), system, server, name, by, expires_at],
            )
        })
        .await
        .map(drop)
    }

    /// Spends an installer token: if it exists and has not expired, deletes it (so it
    /// works once) and returns what installer it is for. None otherwise.
    pub async fn consume_install_token(
        &self,
        token_hash: [u8; 32],
    ) -> anyhow::Result<Option<InstallToken>> {
        self.run(move |db| {
            let now = Utc::now().timestamp();
            let found = db
                .query_row(
                    "SELECT system, server, name, created_by FROM install_tokens
                     WHERE token_hash = ?1 AND expires_at >= ?2",
                    params![token_hash.as_slice(), now],
                    |row| {
                        Ok(InstallToken {
                            system: row.get(0)?,
                            server: row.get(1)?,
                            name: row.get(2)?,
                            created_by: row.get(3)?,
                        })
                    },
                )
                .optional()?;
            if found.is_some() {
                db.execute("DELETE FROM install_tokens WHERE token_hash = ?1", [token_hash.as_slice()])?;
            }
            Ok(found)
        })
        .await
    }

    /// The 32-byte ed25519 seed of a named signing key, creating it on first use.
    pub async fn signing_seed(&self, name: &str, create: [u8; 32]) -> anyhow::Result<[u8; 32]> {
        let name = name.to_owned();
        self.run(move |db| {
            db.execute(
                "INSERT INTO signing_keys (name, secret) VALUES (?1, ?2) ON CONFLICT(name) DO NOTHING",
                params![name, create.as_slice()],
            )?;
            let secret: Vec<u8> =
                db.query_row("SELECT secret FROM signing_keys WHERE name = ?1", [name], |r| r.get(0))?;
            Ok(secret)
        })
        .await
        .and_then(|secret| {
            <[u8; 32]>::try_from(secret.as_slice())
                .map_err(|_| anyhow::anyhow!("stored signing key is not 32 bytes"))
        })
    }

    /// Marks a certificate revoked. Returns false if unknown or already revoked.
    pub async fn revoke_agent_cert(&self, serial: &str, by: &str) -> anyhow::Result<bool> {
        let (serial, by) = (serial.to_owned(), by.to_owned());
        self.run(move |db| {
            Ok(db.execute(
                "UPDATE agent_certs SET revoked_at = ?2, revoked_by = ?3 WHERE serial = ?1 AND revoked_at IS NULL",
                params![serial, Utc::now().timestamp(), by],
            )? == 1)
        })
        .await
    }

    /// The serials of every revoked certificate, for the file the collector reads.
    pub async fn revoked_serials(&self) -> anyhow::Result<Vec<String>> {
        self.run(|db| {
            db.prepare("SELECT serial FROM agent_certs WHERE revoked_at IS NOT NULL ORDER BY serial")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Duration;
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn sessions_expire_when_idle_and_absolutely() {
        let store = Store::in_memory().unwrap();
        store.add_user("ana", "hash", crate::perm::Permission::ALL).await.unwrap();
        let user = store.find_user("ANA").await.unwrap().unwrap();
        let start = Utc::now();
        let valid = async |at| store.session_username([1; 32], at).await.unwrap().is_some();

        store.create_session([1; 32], user.id, start).await.unwrap();
        assert!(valid(start + Duration::minutes(59)).await);
        assert!(valid(start + Duration::minutes(118)).await, "activity extends the session");
        assert!(!valid(start + Duration::minutes(179)).await, "an hour of silence ends it");

        store.delete_session([1; 32]).await.unwrap();
        store.create_session([1; 32], user.id, start).await.unwrap();
        for minutes in (30..12 * 60).step_by(30) {
            assert!(valid(start + Duration::minutes(minutes)).await);
        }
        assert!(!valid(start + Duration::hours(12)).await, "activity cannot extend it forever");
    }

    #[tokio::test]
    async fn changing_the_password_ends_sessions() {
        let store = Store::in_memory().unwrap();
        store.add_user("ana", "old", crate::perm::Permission::ALL).await.unwrap();
        let id = store.find_user("ana").await.unwrap().unwrap().id;
        let now = Utc::now();
        for token in [[7; 32], [8; 32]] {
            store.create_session(token, id, now).await.unwrap();
        }
        assert!(store.set_password("ana", "new", Some([8; 32])).await.unwrap());
        assert!(store.session_username([7; 32], now).await.unwrap().is_none());
        assert!(store.session_username([8; 32], now).await.unwrap().is_some());
        assert!(store.set_password("ana", "newer", None).await.unwrap());
        assert!(store.sessions("ana", [8; 32], now).await.unwrap().is_empty());
        assert!(!store.set_password("nobody", "x", None).await.unwrap());
    }

    #[tokio::test]
    async fn migrates_old_role_based_database_to_per_user_permissions() {
        use crate::perm::Permission;
        // An old database: a users table with a role_id and no `permissions` column.
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                 permissions TEXT NOT NULL, builtin INTEGER NOT NULL DEFAULT 0) STRICT;
             CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                 password_hash TEXT NOT NULL, created_at INTEGER NOT NULL,
                 role_id INTEGER REFERENCES roles(id)) STRICT;",
        )
        .unwrap();
        // A custom role (not upserted by the migration) and two accounts: one with
        // that role, one with no role at all (a pre-roles account).
        db.execute(
            "INSERT INTO roles (name, permissions, builtin) VALUES ('Legacy', ?1, 0)",
            [crate::perm::to_json(&[Permission::ViewEvents, Permission::ViewAlerts])],
        )
        .unwrap();
        db.execute(
            "INSERT INTO users (username, password_hash, created_at, role_id)
             VALUES ('vi', 'h', 0, (SELECT id FROM roles WHERE name = 'Legacy'))",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO users (username, password_hash, created_at, role_id) VALUES ('old', 'h', 0, NULL)", [])
            .unwrap();

        let store = Store::init(db).unwrap();
        // The role's permissions move onto the account verbatim.
        assert_eq!(
            store.user_permissions("vi").await.unwrap(),
            vec![Permission::ViewEvents, Permission::ViewAlerts]
        );
        // A pre-roles account (no role) becomes a full administrator, as before.
        assert_eq!(store.user_permissions("old").await.unwrap().len(), Permission::ALL.len());
        // Running the migration again is a no-op: the column already exists.
        assert_eq!(
            store.user_permissions("vi").await.unwrap(),
            vec![Permission::ViewEvents, Permission::ViewAlerts]
        );
    }

    #[tokio::test]
    async fn alert_history_keeps_every_step() {
        let store = Store::in_memory().unwrap();
        store.add_alert_activity("a1", "ana", Some("investigating"), "").await.unwrap();
        store.add_alert_activity("a1", "bo", None, "It was the backup job").await.unwrap();
        store.add_alert_activity("a1", "bo", Some("false_positive"), "").await.unwrap();
        store.add_alert_activity("a2", "ana", None, "looking").await.unwrap();
        let statuses = store.alert_statuses().await.unwrap();
        assert_eq!(statuses.len(), 1, "a note alone sets no status");
        assert_eq!(statuses.get("a1").unwrap().status.as_deref(), Some("false_positive"));
        assert_eq!(store.alert_activity("a1").await.unwrap().len(), 3);
        assert!(store.run(|db| db.execute("DELETE FROM alert_activity", [])).await.is_err());
        assert!(store.run(|db| db.execute("UPDATE alert_activity SET note = 'x'", [])).await.is_err());
    }

    #[tokio::test]
    async fn the_audit_log_is_append_only() {
        let store = Store::in_memory().unwrap();
        store.audit("ana", "::1", "login", "success", json!({})).await.unwrap();
        assert!(store.run(|db| db.execute("DELETE FROM audit_log", [])).await.is_err());
        assert!(store.run(|db| db.execute("UPDATE audit_log SET username = 'x'", [])).await.is_err());
        assert_eq!(store.audit_entries(AuditFilter::newest(10)).await.unwrap().len(), 1);
    }
}
