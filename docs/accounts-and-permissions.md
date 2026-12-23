# Accounts and permissions

Drix SIEM has local accounts with **per-account permissions**: each account carries its own
set of permissions, so you decide exactly what each person can see and do.

## Managing accounts

Accounts can be managed from the command line or from the dashboard (the account-management
pages need the **Manage users** permission).

From the command line:

```sh
./start.sh add-user      # create an account (you set the password)
./start.sh password      # change an account's password
./start.sh users         # list accounts
```

`install.sh` creates the first account during setup.

From the dashboard, an admin can create accounts, set each account's permissions (from a
**preset** or by hand), create permission **presets/roles**, and delete accounts. Two
safety rules apply: **you cannot delete your own account, and you cannot change your own
permissions** — another admin has to do either. This stops someone locking themselves out
or quietly granting themselves more access.

## The permissions

| Permission | Lets the account… |
|---|---|
| **View events** | Search and view events |
| **View alerts** | See alerts |
| **Handle alerts** | Change alert status and add notes |
| **View devices** | See devices and threat-intelligence status |
| **Manage devices** | Add, revoke and uninstall devices; mint install tokens |
| **View audit** | Read the audit log |
| **Manage users** | Manage accounts and roles |
| **Manage settings** | Change SIEM settings |

Give each account only what it needs — e.g. an analyst might get *View events*, *View
alerts*, *Handle alerts* and *View devices*, while only an administrator gets *Manage
users* and *Manage devices*.

## Passwords and sessions

- Passwords are hashed with **Argon2id**. Only a **hash** of each session token is stored.
- Logins are **throttled** to slow down guessing.
- **Settings** lets you change your own password and see and end your other sessions
  (**End other sessions** logs out everywhere but here).
- Pages never auto-refresh, so an unattended session isn't kept alive by background
  polling.

## The audit log

Every login, logout, search, and account or device change is written to an **append-only**
audit log, with the user, time, result and address. It can't be edited or deleted from the
application. View it on the **Audit log** page (needs *View audit*), or from the command
line:

```sh
./start.sh audit [count]
```

On the page, click any row for the full entry in a side panel; a search entry has a
**Repeat this search** link. See [Using the dashboard](using-the-dashboard.md#the-audit-log-panel).

Recorded actions include `login`, `logout`, `events.search`, `events.summary`,
`audit.view`, `password.change`, `user.add`, `user.permissions`, `alert.update`,
`agent.enroll`, `agent.revoke`, `agent.uninstall`, `agent.cancel_command` and
`agent.install_token`.

> The audit log is append-only **for the application**, not for someone with root on the
> server. See [Security model](security.md).
