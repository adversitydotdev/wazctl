# Output Formats, Queries & Scripting Conventions

`wazctl` is designed to work smoothly both interactively in your terminal and inside shell scripts and CI pipelines. This page explains the conventions shared across almost every command.

---

## Global Flags

Available on every `wazctl` command:

| Flag | Default | Description |
| --- | --- | --- |
| `--config <path>` | *(auto-discovered)* | Explicit config file path (overrides default search and `WAZCTL_CONFIG`). |
| `-o, --output <format>` | `table` | Output format: `table`, `json`, or `yaml`. |
| `--timeout <duration>` | `30s` | HTTP request timeout (Go duration syntax, e.g. `10s`, `2m`). |
| `--verbose` | `false` | Print diagnostic information (such as resolved server URL) to `stderr`. |
| `--skip-version-check` | `false` | Skip the automatic `GET /` Wazuh version compatibility check. |

---

## Output Formats (`-o, --output`)

Every structured command supports three output formats:

=== "Table (default)"

    Aligned, tab-delimited columns for quick terminal inspection (similar to `kubectl`):

    ```bash
    wazctl agents list
    ```

    Commands that do not define a custom tabular layout automatically fall back to formatted JSON.

=== "JSON (`-o json`)"

    Indented, machine-parseable JSON written to `stdout` — ideal for `jq` and scripting:

    ```bash
    wazctl agents list --status active -o json | jq -r '.affected_items[].name'
    ```

=== "YAML (`-o yaml`)"

    Normalized through JSON first so OpenAPI-generated structs always render with their canonical Wazuh API wire field names:

    ```bash
    wazctl logtest run -o yaml -e "..."
    ```

### Commands with Dedicated Table Layouts

| Command | Columns |
| --- | --- |
| `agents list`, `agents outdated`, `groups agents` | `ID`, `NAME`, `IP`, `STATUS`, `VERSION`, `GROUPS` |
| `agents summary` | `METRIC`, `COUNT` |
| `agents add` | `FIELD`, `VALUE` |
| `groups list` | `NAME`, `AGENTS`, `CONFIG_SUM`, `MERGED_SUM` |
| `rules list` | `ID`, `LEVEL`, `GROUPS`, `FILENAME`, `DESCRIPTION` |
| `rules files`, `decoders files` | `FILENAME`, `DIR`, `STATUS` |
| `decoders list` | `NAME`, `POSITION`, `STATUS`, `FILENAME` |
| `lists list` | `FILENAME`, `DIR`, `ENTRIES` |
| `manager status` | `DAEMON`, `STATUS` |
| `manager logs` | `TIMESTAMP`, `LEVEL`, `TAG`, `DESCRIPTION` |
| `cluster nodes` | `NAME`, `TYPE`, `IP`, `VERSION` |
| `user list`, `user whoami` | `ID`, `USERNAME`, `ALLOW_RUN_AS`, `ROLES` |
| `rbac roles list` | `ID`, `NAME` |
| `rbac policies list` | `ID`, `NAME`, `EFFECT`, `ACTIONS`, `RESOURCES` |
| `test validate` | `FILE`, `SUITE`, `CASES`, `FIXTURES`, `STATUS`, `ERROR` |
| `test rule` | `SUITE`, `CASE`, `STATUS`, `RULE`, `LEVEL`, `DECODER`, `DETAIL` |

### Raw Output (`--raw`)

Several file-fetching and low-level commands provide a `--raw` flag that bypasses JSON/YAML formatting and writes verbatim bytes to `stdout`:

- `wazctl agents add --raw` — prints only the raw base64 key (`--method api`) or raw install command (`--method deploy`)
- `wazctl agents key <id> --raw` — prints only the base64 registration key
- `wazctl groups config get <group> --raw` — prints raw `agent.conf` XML
- `wazctl rules get <file> --raw` — prints raw rule XML
- `wazctl decoders get <file> --raw` — prints raw decoder XML
- `wazctl lists get <file> --raw` — prints raw CDB `key:value` text
- `wazctl manager config get --raw` — prints raw `ossec.conf` XML
- `wazctl api request ... --raw` — prints the raw HTTP response body

---

## Standard Collection Query Flags

Collection listing commands (`agents list`, `agents outdated`, `groups list`, `groups agents`, `rules list`, `rules files`, `decoders list`, `decoders files`, `lists list`, `lists files`, `manager logs`, `cluster nodes`, `tasks list`, `user list`, `rbac roles list`, `rbac policies list`) share the standard Wazuh query flags:

| Flag | Example | Description |
| --- | --- | --- |
| `--limit <int>` | `--limit 50` | Maximum number of items to return (Wazuh server default: `500`). |
| `--offset <int>` | `--offset 100` | Zero-based offset of the first item to return for pagination. |
| `--search <str>` | `--search sshd` | Substring match across searchable fields (prefix with `-` in Wazuh for negated search). |
| `--sort <expr>` | `--sort +id,-name` | Comma-separated sort fields (`+` ascending, `-` descending). |
| `--q <expr>` | `--q "status=active;os.platform=ubuntu"` | Wazuh [query language (WQL)](https://documentation.wazuh.com/current/user-manual/api/queries.html) filter expression. |

### Query Examples

```bash
# Paginate through active Ubuntu agents sorted by name
wazctl agents list \
  --q "status=active;os.platform=ubuntu" \
  --sort "+name" \
  --limit 25 \
  --offset 0 \
  -o table

# Find high-severity SSH rules
wazctl rules list --group sshd --level 10-15 --sort "-level" -o table

# Filter manager logs for recent errors from analysisd
wazctl manager logs --tag wazuh-analysisd --level error --limit 20 -o table
```

---

## Reading from `stdin` (`-f -` and `--password-stdin`)

Commands that accept a local file with `-f, --file` support `-` to read from `stdin`:

```bash
cat local_rules.xml | wazctl rules put local_rules.xml -f - --overwrite
cat agent.conf | wazctl groups config put linux-servers -f -
echo '{"events":["test"]}' | wazctl api request POST /events -f -
```

Similarly:

- `wazctl logtest run` reads from `stdin` automatically when neither `-e` nor `-f` is passed.
- `wazctl user add` and `wazctl user update` accept `--password-stdin` to avoid leaking passwords in shell history or `ps` output.

---

## Destructive Actions & Confirmation Prompts

Destructive or fleet-wide commands prompt for confirmation on `stderr` (`[y/N]:`) when running in an interactive terminal:

- `agents remove`
- `agents reconnect --all`
- `agents restart --all`
- `agents upgrade --all`
- `groups delete`
- `rules delete`, `decoders delete`, `lists delete`
- `manager config update`, `manager restart`
- `cluster restart`
- `user delete`
- `rbac roles delete`, `rbac policies delete`
- `localenv docker clean`

Two important behaviors to know:

1. **Skip prompts explicitly:** pass `-y` / `--yes` to auto-approve interactively or in scripts.
2. **Non-interactive stdin:** when `stdin` is not a TTY (e.g., inside a pipe, cron job, or CI runner), `confirmAction` proceeds automatically without hanging on input. Passing `-y` in automation is still recommended for clarity.

---

## `stdout` vs `stderr` and Exit Codes

- **Structured data and command output** always go to `stdout`.
- **Errors, confirmation prompts, compatibility warnings, and `--verbose` diagnostics** go to `stderr`.
- **Exit code `0`**: command succeeded (and for `test validate` / `test rule`, all validations and assertions passed).
- **Exit code `1`**: command failed, validation failed, one or more rule test assertions failed/errored, or an interactive confirmation was aborted.
- **Signals (`SIGINT`, `SIGTERM`)**: handled cleanly via `signal.NotifyContext`, cancelling in-flight HTTP requests immediately.
