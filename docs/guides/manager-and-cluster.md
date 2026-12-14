# Manager, Cluster & Tasks

This guide covers inspecting and operating the Wazuh manager (`wazctl manager`), multi-node clusters (`wazctl cluster`), and asynchronous manager tasks (`wazctl tasks`).

---

## Wazuh Manager (`wazctl manager`)

### Daemon Status & Manager Info

```bash
# Check running status of every manager daemon
wazctl manager status -o table

# Fetch manager metadata (version, installation path, type, max_agents, etc.)
wazctl manager info -o yaml
```

`manager status -o table` renders a sorted `DAEMON` / `STATUS` table (e.g. `wazuh-analysisd`, `wazuh-apid`, `wazuh-db`, `wazuh-modulesd`, `wazuh-remoted`).

### Inspect Manager Logs (`ossec.log`)

```bash
# Fetch the latest 25 log entries
wazctl manager logs --limit 25 -o table

# Filter by daemon tag and severity level
wazctl manager logs --tag wazuh-analysisd --level error -o table
wazctl manager logs --level warning --search "rule" --limit 50 -o table
```

Flags:

- `--tag <daemon>`: filter by daemon/component tag (e.g. `wazuh-analysisd`, `wazuh-remoted`, `wazuh-modulesd`)
- `--level <level>`: filter by severity (`info`, `error`, `warning`, `debug`)
- Standard [query flags](output-and-queries.md#standard-collection-query-flags): `--limit`, `--offset`, `--search`, `--sort`, `--q`

### Manage `ossec.conf`

```bash
# Fetch full ossec.conf as raw XML
wazctl manager config get --raw > ossec.conf

# Inspect a specific section or field as YAML
wazctl manager config get --section global -o yaml
wazctl manager config get --section ruleset --field rule_dir -o yaml

# Validate the current configuration on the manager
wazctl manager config validate

# Upload a new ossec.conf (prompts for confirmation unless -y is set)
wazctl manager config update -f ./ossec.conf
cat ./ossec.conf | wazctl manager config update -f - -y
```

!!! warning "Validate before restarting"
    Always run `wazctl manager config validate` after uploading a new `ossec.conf` or custom ruleset before calling `wazctl manager restart`.

### Restart the Manager

```bash
wazctl manager restart
# Non-interactive:
wazctl manager restart -y
```

---

## Wazuh Cluster (`wazctl cluster`)

Use `wazctl cluster` to check clustering state, inspect master/worker nodes, verify ruleset synchronization, and trigger rolling or targeted node restarts.

### Cluster Status & Nodes

```bash
# Check whether clustering is enabled and running
wazctl cluster status -o yaml

# List all cluster nodes
wazctl cluster nodes -o table

# Filter by node type (master or worker) or node name(s)
wazctl cluster nodes --type worker -o table
wazctl cluster nodes --nodes master-node,worker-01 -o table
```

### Healthcheck & Ruleset Sync Status

```bash
# Run a cluster healthcheck across all nodes (or specific nodes)
wazctl cluster health -o yaml
wazctl cluster health --nodes worker-01,worker-02 -o yaml

# Verify every worker has synchronized rules, decoders, CDB lists, and group configs
wazctl cluster sync-status -o yaml
wazctl cluster sync-status --nodes worker-01
```

### Restart Cluster Nodes

```bash
# Restart ALL nodes in the cluster (prompts for confirmation)
wazctl cluster restart

# Restart specific nodes only
wazctl cluster restart --nodes worker-01,worker-02 -y
```

---

## Inspecting Asynchronous Tasks (`wazctl tasks`)

Operations such as agent WPK upgrades run asynchronously in Wazuh's task manager (`GET /tasks/status`). Use `wazctl tasks list` (alias: `wazctl task list`) to inspect task state and troubleshoot failures:

```bash
# List all recent tasks
wazctl tasks list -o yaml

# Filter by module, command, status, node, agent IDs, or task IDs
wazctl tasks list --module upgrade_module --status "In progress"
wazctl tasks list --agents 001,002 --command upgrade
wazctl tasks list --tasks 101,102
wazctl tasks list --node master-node --status Failed
```

Flags on `wazctl tasks list`:

| Flag | Description |
| --- | --- |
| `--tasks <id,...>` | Filter by task ID(s). |
| `--agents <id,...>` | Filter by agent ID(s). |
| `--command <name>` | Filter by command name (e.g. `upgrade`, `upgrade_custom`). |
| `--node <name>` | Filter by cluster node name. |
| `--module <name>` | Filter by module name (e.g. `upgrade_module`). |
| `--status <status>` | Filter by task status (e.g. `Done`, `In progress`, `Failed`). |
| `--limit`, `--offset`, `--search`, `--sort`, `--q` | Standard query flags. |
