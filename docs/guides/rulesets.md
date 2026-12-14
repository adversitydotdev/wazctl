# Rules, Decoders & CDB Lists

`wazctl` provides a uniform CRUD interface for all three Wazuh ruleset artifacts:

- **`wazctl rules`** — detection rules (`etc/rules`, `ruleset/rules`)
- **`wazctl decoders`** (alias: `decoder`) — log decoders (`etc/decoders`, `ruleset/decoders`)
- **`wazctl lists`** (alias: `cdb-lists`) — CDB key/value lookup lists (`etc/lists`)

Every resource supports the same five subcommands: `list`, `files`, `get`, `put`, and `delete` (`rm`).

---

## Detection Rules (`wazctl rules`)

### List Loaded Rules

```bash
# List rules in table view
wazctl rules list --limit 20 -o table

# Filter by rule ID(s)
wazctl rules list --id 5710,5712 -o yaml

# Filter by group, level (single or range), status, filename, or directory
wazctl rules list --group sshd --level 5-12 -o table
wazctl rules list --dir etc/rules --status enabled -o table
wazctl rules list --filename local_rules.xml -o table
```

Flags on `rules list`:

- `--id <int,int...>`: filter by rule ID(s)
- `--status <status>`: `enabled`, `disabled`, or `all`
- `--group <group>`: filter by rule group
- `--level <level>`: exact level (`10`) or range (`7-12`)
- `--filename <name,...>`: filter by rule filename(s)
- `--dir <path>`: filter by relative directory (e.g. `etc/rules`, `ruleset/rules`)
- Standard [query flags](output-and-queries.md#standard-collection-query-flags): `--limit`, `--offset`, `--search`, `--sort`, `--q`

### Manage Rule Files

```bash
# List rule files
wazctl rules files --dir etc/rules -o table

# Fetch raw XML of a rule file
wazctl rules get local_rules.xml --raw
wazctl rules get 0095-sshd_rules.xml --dir ruleset/rules --raw

# Upload a custom rule file (fails if it exists unless --overwrite is set)
wazctl rules put 100100-custom-ssh.xml -f ./rules/100100-custom-ssh.xml --overwrite

# Upload from stdin
cat ./rules/100100-custom-ssh.xml | wazctl rules put 100100-custom-ssh.xml -f - --overwrite

# Delete a custom rule file
wazctl rules delete 100100-custom-ssh.xml -y
```

---

## Log Decoders (`wazctl decoders`)

### List Loaded Decoders

```bash
# List decoders
wazctl decoders list --limit 25 -o table

# Filter by name, filename, directory, or status
wazctl decoders list --name sshd,json -o yaml
wazctl decoders list --dir etc/decoders -o table
```

Flags on `decoders list`:

- `--name <name,...>`: filter by decoder name(s)
- `--status <status>`: `enabled`, `disabled`, or `all`
- `--filename <name,...>`: filter by decoder filename(s)
- `--dir <path>`: filter by relative directory (e.g. `etc/decoders`, `ruleset/decoders`)
- Standard query flags: `--limit`, `--offset`, `--search`, `--sort`, `--q`

### Manage Decoder Files

```bash
# List decoder files
wazctl decoders files --dir etc/decoders -o table

# Fetch raw decoder XML
wazctl decoders get local_decoder.xml --raw

# Upload or overwrite a custom decoder file
wazctl decoders put custom_app_decoder.xml -f ./decoders/custom_app_decoder.xml --overwrite

# Delete a custom decoder file
wazctl decoders delete custom_app_decoder.xml -y
```

---

## CDB Lookup Lists (`wazctl lists`)

Wazuh CDB lists store `key:value` pairs for fast rule lookups (such as threat-intel IP lists or allowlisted service accounts).

```bash
# List CDB lists and entry counts
wazctl lists list -o table

# List CDB list files on the manager
wazctl lists files -o json

# Fetch raw CDB list text
wazctl lists get security-eventchannel --raw

# Upload a custom CDB list
wazctl lists put blocked-ips -f ./lists/blocked-ips --overwrite

# Upload from stdin
printf '203.0.113.10:scanner\n198.51.100.7:tor-exit\n' | \
  wazctl lists put blocked-ips -f - --overwrite

# Delete a CDB list
wazctl lists delete blocked-ips -y
```

---

## Applying Changes & Safe Rule Deployment

!!! important "Manager restart & validation"
    Wazuh's `logtest` engine automatically picks up newly uploaded rule/decoder files on new sessions, while the live analysis engine (`wazuh-analysisd`) requires a manager or cluster restart to reload rulesets in production.

    A safe deployment workflow looks like:

    1. Validate and test locally using [Rule Testing (v2)](../rule-testing/overview.md):
       ```bash
       wazctl test rule ./tests/ --deploy -o table
       ```
    2. Upload production files with `wazctl rules put` / `decoders put` / `lists put`.
    3. Validate manager config:
       ```bash
       wazctl manager config validate
       ```
    4. Restart the manager (or cluster):
       ```bash
       wazctl manager restart
       # or in a cluster:
       wazctl cluster restart
       ```
