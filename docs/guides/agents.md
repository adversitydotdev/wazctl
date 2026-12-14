# Managing Agents

The `wazctl agents` command group (aliases: `wazctl agent`, `wazctl api agents`) manages the full lifecycle of enrolled Wazuh agents — from fleet inventory and enrollment to reconnecting, restarting, WPK upgrading, and removal.

![wazctl agents list, filtered queries, and rules list demo](../assets/demo-agents.gif)

---

## Inspecting Your Fleet

### List Agents

```bash
# List all agents in a table
wazctl agents list -o table

# Filter by status and group
wazctl agents list --status active,pending --group linux-prod -o table

# Search, sort, and paginate
wazctl agents list --search web- --sort "+id" --limit 50 --offset 0 -o table

# Filter using a Wazuh query expression (--q)
wazctl agents list --q "os.platform=ubuntu;version!=Wazuh v4.12.0" -o table
```

Flags:

- `--status <list>`: comma-separated or repeatable agent statuses (`active`, `disconnected`, `never_connected`, `pending`)
- `--group <name>`: filter by agent group
- Standard [query flags](output-and-queries.md#standard-collection-query-flags): `--limit`, `--offset`, `--search`, `--sort`, `--q`

### Fleet Summary

Fetch connection status counts, configuration sync status, and OS distribution in one command:

```bash
wazctl agents summary -o table
# Full JSON including OS breakdown:
wazctl agents summary -o json
```

### Outdated Agents

Find agents running an older Wazuh version than the manager:

```bash
wazctl agents outdated -o table
wazctl agents outdated --sort "+version" --limit 100 -o table
```

---

## Enrolling Agents & Retrieving Keys

### Register a New Agent

```bash
# Register an agent allowing any IP
wazctl agents add --name web-prod-01

# Restrict enrollment to a specific IP or CIDR
wazctl agents add -n db-prod-01 --ip 10.20.30.40
```

Flags:

- `-n, --name <name>` *(required)*: agent name
- `--ip <ip|cidr|ANY>` *(optional)*: agent IP address, CIDR range, or `ANY`

The response includes the newly assigned agent `id` and registration `key`.

### Fetch an Agent's Registration Key

```bash
# Structured JSON response
wazctl agents key 003

# Raw base64 key only (ready to pass to manage_agents -i)
KEY=$(wazctl agents key 003 --raw)
```

---

## Reconnecting & Restarting Agents

### Guard Against Accidental Fleet-Wide Operations

The Wazuh API treats an omitted `agents_list` as "all agents". To prevent mistakes, `wazctl` **requires** you to pass either explicit agent IDs or `--all` (and never both). Passing `--all` also prompts for confirmation unless `-y` is supplied.

### Reconnect Agents

Force one or more agents (or all agents) to drop and re-establish their manager connection:

```bash
wazctl agents reconnect 001 002
wazctl agents reconnect --all -y
```

### Restart Agents

You can target restarts in four mutually exclusive ways — by **agent IDs**, by **group**, by **cluster node**, or **all**:

```bash
# By specific agent IDs
wazctl agents restart 001 002

# All agents in a group
wazctl agents restart --group web-servers

# All agents reporting to a specific cluster node
wazctl agents restart --node worker-01

# All enrolled agents
wazctl agents restart --all -y
```

---

## Upgrading Agents (WPK)

### Trigger an Upgrade

```bash
# Upgrade specific agents to the latest WPK version
wazctl agents upgrade 001 002

# Upgrade to a pinned Wazuh version
wazctl agents upgrade 001 --version v4.12.0

# Force reinstall even if already at target version
wazctl agents upgrade 001 --version v4.12.0 --force

# Upgrade the entire fleet
wazctl agents upgrade --all -y
```

Flags:

- `--all`: target all enrolled agents
- `--version <ver>`: target Wazuh agent version (default: latest)
- `--force`: force upgrade even if already at the target version
- `-y, --yes`: skip confirmation prompt when using `--all`

### Monitor Upgrade Results

WPK upgrades execute asynchronously on the manager. Check upgrade results per agent or across all agents:

```bash
wazctl agents upgrade-status
wazctl agents upgrade-status 001 002
```

You can also inspect underlying upgrade tasks with [`wazctl tasks list --module upgrade_module`](manager-and-cluster.md#inspecting-asynchronous-tasks-wazctl-tasks).

---

## Removing Agents

`wazctl agents remove` (aliases: `delete`, `rm`) removes agents by explicit ID or by bulk filter with `--all`:

```bash
# Remove specific agents by ID
wazctl agents remove 004 005

# Permanently purge from client.keys so the ID cannot be reused by stale keys
wazctl agents remove 004 --purge -y

# Clean up all agents disconnected for more than 14 days
wazctl agents remove --all --status disconnected --older-than 14d -y

# Clean up never-connected agents matching a WQL filter
wazctl agents remove --all --status never_connected --q "name~ephemeral-*" -y
```

Flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--all` | `false` | Target all agents matching the provided filters instead of explicit IDs. |
| `--status <list>` | `all` | Status filter (e.g. `disconnected`, `never_connected`, `all`). |
| `--older-than <dur>` | `""` *(see note below)* | Only remove agents disconnected longer than this duration (e.g. `7d`, `12h`, `0s`). |
| `--purge` | `false` | Permanently remove the agent from the key store. |
| `--q <expr>` | `""` | Wazuh query filter expression. |
| `-y, --yes` | `false` | Skip interactive confirmation prompt. |

!!! note "Automatic `older_than=0s` for explicit agent IDs"
    Wazuh's `DELETE /agents` API enforces a default `7d` bulk-cleanup guard that silently refuses to delete recently registered agents unless `older_than=0s` is sent. When you pass **explicit agent IDs** to `wazctl agents remove` without `--older-than`, `wazctl` automatically sends `older_than=0s` so newly enrolled agents can be deleted immediately. When using `--all`, Wazuh's safety default applies unless you explicitly pass `--older-than`.
