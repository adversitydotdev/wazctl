# Managing Agent Groups & `agent.conf`

Wazuh agent groups allow you to push centralized `agent.conf` settings to cohorts of agents (for example `linux-web`, `windows-dc`, or `pci-scope`). Use `wazctl groups` (alias: `wazctl group`) to manage groups, memberships, and centralized XML configurations.

---

## Listing, Creating & Deleting Groups

### List Groups

```bash
# List all groups with agent counts and configuration checksums
wazctl groups list -o table

# Filter to specific group names
wazctl groups list --groups default,linux-web -o table

# Search and sort
wazctl groups list --search prod --sort "+name" -o table
```

Table output displays `NAME`, `AGENTS`, `CONFIG_SUM`, and `MERGED_SUM`.

### Create a Group

```bash
wazctl groups create linux-web
```

### Delete Groups

Delete one or more groups (alias: `rm`):

```bash
wazctl groups delete staging-temp old-group
wazctl groups delete staging-temp -y
```

---

## Managing Group Membership

### List Agents in a Group

```bash
wazctl groups agents linux-web -o table

# Filter members by status or WQL
wazctl groups agents linux-web --status disconnected -o table
wazctl groups agents linux-web --q "os.name=Ubuntu" -o table
```

### Assign Agents to a Group

Assign one or more agent IDs to a group. By default, agents keep their existing group memberships and are added to the new group:

```bash
# Add agents 001 and 002 to linux-web (multigroup)
wazctl groups assign linux-web 001 002

# Replace all existing groups on agent 003 so it belongs ONLY to quarantine
wazctl groups assign quarantine 003 --force-single-group
```

### Remove Agents from a Group

```bash
wazctl groups unassign linux-web 001 002
```

---

## Managing Centralized `agent.conf`

### Fetch `agent.conf`

Retrieve a group's centralized configuration as structured JSON/YAML or as raw XML:

```bash
# Parsed JSON/YAML
wazctl groups config get linux-web -o yaml

# Raw XML (ideal for editing or storing in Git)
wazctl groups config get linux-web --raw > linux-web-agent.conf
```

### Upload `agent.conf`

Upload a local XML file (or pipe from `stdin` via `-f -`) to replace a group's `agent.conf`:

```bash
wazctl groups config put linux-web -f linux-web-agent.conf

# Or pipe directly from stdin
cat linux-web-agent.conf | wazctl groups config put linux-web -f -
```

!!! tip "GitOps workflow for `agent.conf`"
    Store each group's `agent.conf` in a Git repository and deploy changes in CI using:
    ```bash
    wazctl groups config put linux-web -f groups/linux-web/agent.conf
    ```
    After uploading, check `CONFIG_SUM` / `MERGED_SUM` in `wazctl groups list -o table` and `wazctl agents summary -o table` (`config_synced` vs `config_not_synced`) to confirm rollout across the fleet.
