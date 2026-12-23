# Using the dashboard

The web page is where you search, investigate and keep an eye on things. Open it at
`https://<server>:8443` and log in.

## The pages

- **Overview** — the period as a whole, with open alerts. Everything on it is a link to
  the events behind it. Click a column in the chart, or drag across several, to zoom in.
  **Not fully understood** lists lines that still need a parser.
- **Alerts** — what the rules found. Open one to see what it means, the events behind it,
  and its history, and to handle it. See [Alerts and rules](alerts-and-rules.md).
- **Events** — full-text and filtered search over every stored event (see the search
  language below). Click any row to open its full detail in a side panel.
- **Attack map** — a globe with a glowing arc from every source country to this network,
  points sized by volume, and a ranked list; click a country to see its events. Needs
  threat intelligence (country data) enabled.
- **Devices** — everything that sends logs, when last heard from, and 24-hour activity.
  **Add a device** builds the agent installers. See [Managing devices](managing-devices.md).
- **Audit log** — who logged in and searched for what. Click a row to open the full entry
  in a side panel (the same behaviour as Events). See below.
- **Settings** — theme, your password, your other sessions, and the state of the country
  data and blocklists.

## Searching events

Type text, filters, or both. For example:

```
failed ip:203.0.113.5 port:22
```

The filter names are:

`ip`, `port`, `host`, `user`, `type`, `category`, `action`, `severity`, `source`,
`parsing`, `country` (two letters, e.g. `country:CN`), and `listed`
(`listed:listed` for any blocklist, or `malicious`, `botnet`, `scanner`, `tor`).

Use quotes for values with spaces: `host:"Office UDM Pro"`.

In an event's detail panel, every underlined value starts a search for it (pivoting) — the
basic move of an investigation.

## The audit log panel

The **Audit log** lists every login, logout, search and account change, by everyone, newest
first. Entries can't be edited or deleted from the page.

Click a row to open the full entry in a side panel, with the action, time, user, result,
address and every recorded detail. For a search entry, the panel has a **Repeat this
search** link that re-runs it on the Events page — so you can see exactly what a colleague
was looking at. You can keep clicking rows to step through entries, or use the Newer/Older
buttons.

To find what someone searched for, set the **action** filter to **Search events** (and
optionally filter by **user**).

## Keyboard and conventions

- **Cmd+K** (Ctrl+K) opens a menu to jump to a page or look up an address, port or user.
- Red, orange and yellow always mean **severity**. Blue marks what you can **act on**.
- The address bar always holds the complete search, so it can be bookmarked or shared.
- **Pages do not refresh by themselves.** Each load is recorded in the audit log, and
  automatic polling would keep an unattended session logged in. Use the refresh button.
