//! Permissions and roles.
//!
//! Each account has one role; a role is a named set of permissions. Three roles are
//! built in and cannot be edited or deleted; an admin can create more with any
//! combination of permissions. Managing your own account (password, sessions) needs
//! no permission — everyone may always do that.

use serde::{Deserialize, Serialize};

/// A single capability. The string form is stable: it is stored in the database and
/// sent to the browser, so do not rename an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    ViewEvents,
    ViewAlerts,
    HandleAlerts,
    ViewDevices,
    ManageDevices,
    ViewAudit,
    ManageUsers,
    ManageSettings,
}

impl Permission {
    pub const ALL: &'static [Permission] = &[
        Permission::ViewEvents,
        Permission::ViewAlerts,
        Permission::HandleAlerts,
        Permission::ViewDevices,
        Permission::ManageDevices,
        Permission::ViewAudit,
        Permission::ManageUsers,
        Permission::ManageSettings,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Permission::ViewEvents => "view_events",
            Permission::ViewAlerts => "view_alerts",
            Permission::HandleAlerts => "handle_alerts",
            Permission::ViewDevices => "view_devices",
            Permission::ManageDevices => "manage_devices",
            Permission::ViewAudit => "view_audit",
            Permission::ManageUsers => "manage_users",
            Permission::ManageSettings => "manage_settings",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Permission::ALL.iter().copied().find(|p| p.as_str() == name)
    }

    /// A short description for the management page.
    pub fn label(self) -> &'static str {
        match self {
            Permission::ViewEvents => "Search and view events",
            Permission::ViewAlerts => "View alerts",
            Permission::HandleAlerts => "Handle alerts (change status, add notes)",
            Permission::ViewDevices => "View devices and threat-intelligence status",
            Permission::ManageDevices => "Add and revoke devices",
            Permission::ViewAudit => "View the audit log",
            Permission::ManageUsers => "Manage accounts and roles",
            Permission::ManageSettings => "Change SIEM settings",
        }
    }
}

impl Serialize for Permission {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Permission {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        Permission::parse(&name)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown permission {name:?}")))
    }
}

pub const ADMINISTRATOR: &str = "Administrator";
pub const ANALYST: &str = "Analyst";
pub const VIEWER: &str = "Viewer";

/// The built-in roles, kept in step with the code on every start. An admin cannot
/// change these; they are the safe defaults.
pub fn builtin_roles() -> Vec<(&'static str, Vec<Permission>)> {
    use Permission::*;
    vec![
        // Everything.
        (ADMINISTRATOR, Permission::ALL.to_vec()),
        // Day-to-day analysis: read everything and handle alerts, but not manage the
        // SIEM, its devices or its accounts.
        (ANALYST, vec![ViewEvents, ViewAlerts, HandleAlerts, ViewDevices, ViewAudit]),
        // Read-only.
        (VIEWER, vec![ViewEvents, ViewAlerts, ViewDevices]),
    ]
}

/// Serialises a permission set the way the roles table stores it.
pub fn to_json(perms: &[Permission]) -> String {
    serde_json::to_string(perms).unwrap_or_else(|_| "[]".to_owned())
}

/// Parses the stored form, dropping any permission no longer known to this version.
pub fn from_json(text: &str) -> Vec<Permission> {
    serde_json::from_str::<Vec<String>>(text)
        .unwrap_or_default()
        .iter()
        .filter_map(|name| Permission::parse(name))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn permission_names_round_trip() {
        for &p in Permission::ALL {
            assert_eq!(Permission::parse(p.as_str()), Some(p));
        }
        assert_eq!(Permission::parse("nonsense"), None);
    }

    #[test]
    fn json_round_trips_and_drops_unknown() {
        let perms = vec![Permission::ViewEvents, Permission::ManageUsers];
        assert_eq!(from_json(&to_json(&perms)), perms);
        assert_eq!(from_json(r#"["view_events","ghost"]"#), vec![Permission::ViewEvents]);
        assert_eq!(from_json("not json"), Vec::new());
    }

    #[test]
    fn administrator_has_every_permission() {
        let admin = builtin_roles().into_iter().find(|(n, _)| *n == ADMINISTRATOR).unwrap().1;
        assert_eq!(admin.len(), Permission::ALL.len());
    }
}
