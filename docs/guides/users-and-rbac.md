# Users & RBAC

`wazctl` supports managing **Wazuh Manager users**, **OpenSearch / Wazuh Indexer internal users**, and **Wazuh Manager RBAC roles and policies**.

---

## Managing Users (`wazctl user`)

Aliases: `wazctl users`

### Check Your Current Identity (`whoami`)

Inspect the currently authenticated Wazuh API user and optionally include all effective RBAC policies:

```bash
wazctl user whoami -o table
wazctl user whoami --policies -o yaml
```

### List Wazuh Manager Users

```bash
wazctl user list -o table
wazctl user list --ids 1,2 -o table
wazctl user list --search ci-bot -o table
```

### Create a User (`user add`)

`wazctl user add` targets either the **Wazuh Manager** (`-c wazuh`) or the **OpenSearch / Wazuh Indexer** (`-c indexer`).

!!! tip "Use `--password-stdin` to keep secrets out of shell history"
    Prefer `--password-stdin` over `-p/--password` so passwords never appear in `.bash_history`, `.zsh_history`, or `ps` output. (`--password` and `--password-stdin` are mutually exclusive.)

=== "Wazuh Manager User"

    ```bash
    printf '%s' "$NEW_PASS" | wazctl user add \
      -u detection-ci \
      --password-stdin \
      -c wazuh
    ```

=== "Wazuh Indexer (OpenSearch) User"

    Requires the [`indexer` section](../getting-started/configuration.md#indexer-section) to be configured and at least one `-r/--role` backend role:

    ```bash
    printf '%s' "$NEW_PASS" | wazctl user add \
      -u soc-analyst \
      --password-stdin \
      -c indexer \
      -r all_access

    # Multiple backend roles (repeatable or comma-separated)
    printf '%s' "$NEW_PASS" | wazctl user add \
      -u readonly-bot \
      --password-stdin \
      -c indexer \
      -r readall,kibana_read_only
    ```

Flags on `wazctl user add`:

| Flag | Required | Description |
| --- | --- | --- |
| `-u, --username <name>` | Yes | Username for the new account. |
| `-c, --component <target>` | Yes | Target component: `wazuh` or `indexer`. |
| `--password-stdin` | One of password flags | Read password from `stdin` (trailing `\r\n` stripped). |
| `-p, --password <pass>` | One of password flags | Inline password (avoid in shared/logged shells). |
| `-r, --role <role,...>` | When `-c indexer` | Indexer backend role(s) (repeatable or comma-separated). |

### Update a Wazuh User's Password

Update a manager user's password by numeric **user ID** (visible in `wazctl user list -o table`):

```bash
printf '%s' "$ROTATED_PASS" | wazctl user update 101 --password-stdin
```

### Delete Wazuh Users

Delete one or more manager users by numeric **user ID** (alias: `rm`):

```bash
wazctl user delete 101 102
wazctl user delete 101 -y
```

### Assign or Remove RBAC Roles on a User

Attach or detach one or more numeric **role IDs** on a manager user:

```bash
wazctl user role assign 101 100 101
wazctl user role remove 101 101
```

---

## Managing RBAC Roles & Policies (`wazctl rbac`)

Wazuh Manager RBAC connects **Users → Roles → Policies** (each policy grants or denies `actions` on `resources`).

### Policies (`wazctl rbac policies` / `policy`)

```bash
# List policies
wazctl rbac policies list -o table
wazctl rbac policies list --ids 100,101 -o yaml

# Create a least-privilege policy (effect defaults to "allow")
wazctl rbac policies create \
  --name rule-testing-ci \
  --actions "rules:read,rules:update,rules:delete,decoders:read,decoders:update,decoders:delete,lists:read,lists:update,lists:delete,logtest:run" \
  --resources "rule:file:*,decoder:file:*,list:file:*,*:*:*" \
  --effect allow

# Create a deny policy
wazctl rbac policies create \
  --name deny-manager-restart \
  --actions "manager:restart" \
  --resources "node:id:*" \
  --effect deny

# Delete policies by ID
wazctl rbac policies delete 105 -y
```

Flags on `rbac policies create`:

| Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `--name <name>` | Yes | — | Policy name. |
| `--actions <list>` | Yes | — | Comma-separated or repeatable Wazuh RBAC actions (e.g. `agent:read,agent:restart`). |
| `--resources <list>` | Yes | — | Comma-separated or repeatable Wazuh RBAC resources (e.g. `agent:id:*`). |
| `--effect <effect>` | No | `allow` | `allow` or `deny`. |

### Roles (`wazctl rbac roles` / `role`)

```bash
# List roles
wazctl rbac roles list -o table

# Create a role
wazctl rbac roles create ci-rule-tester

# Attach policy IDs to a role ID
wazctl rbac roles policy assign 102 105

# Detach policy IDs from a role ID
wazctl rbac roles policy remove 102 105

# Delete roles by ID
wazctl rbac roles delete 102 -y
```

---

## End-to-End Example: Provisioning a Least-Privilege CI User

```bash
# 1. Create the policy and note its ID
POLICY_ID=$(wazctl rbac policies create \
  --name ci-logtest-policy \
  --actions "rules:read,rules:update,rules:delete,decoders:read,decoders:update,decoders:delete,lists:read,lists:update,lists:delete,logtest:run" \
  --resources "rule:file:*,decoder:file:*,list:file:*,*:*:*" | jq -r '.data.affected_items[0].id')

# 2. Create the role and attach the policy
ROLE_ID=$(wazctl rbac roles create ci-logtest-role | jq -r '.data.affected_items[0].id')
wazctl rbac roles policy assign "$ROLE_ID" "$POLICY_ID"

# 3. Create the manager user and assign the role
USER_ID=$(printf '%s' "$CI_PASSWORD" | wazctl user add -u ci-bot --password-stdin -c wazuh | jq -r '.data.affected_items[0].id')
wazctl user role assign "$USER_ID" "$ROLE_ID"
```
