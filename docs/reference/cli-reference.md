# CLI Reference

Complete reference of all `wazctl` commands, aliases, arguments, and flags. Run `wazctl <command> --help` for inline usage.

---

## Global Persistent Flags

Available on every command:

| Flag | Default | Description |
| --- | --- | --- |
| `--config <path>` | *(auto-discovered)* | Path to config file (overrides default search and `WAZCTL_CONFIG`). |
| `-o, --output <format>` | `table` | Output format: `table`, `json`, or `yaml` (commands without a table layout fall back to JSON). |
| `--timeout <duration>` | `30s` | HTTP request timeout. |
| `--verbose` | `false` | Enable verbose diagnostic output on `stderr`. |
| `--skip-version-check` | `false` | Skip checking Wazuh server version compatibility. |
| `-h, --help` | — | Display help for any command. |
| `-v, --version` | — | Display `wazctl` version and target Wazuh version (root command). |

### Standard Collection Query Flags

Referenced below as *(query flags)*:

- `--limit <int>`: maximum items to return (server default: `500`)
- `--offset <int>`: pagination offset
- `--search <str>`: substring filter
- `--sort <expr>`: sort fields (e.g. `+id,-name`)
- `--q <expr>`: Wazuh query filter expression (e.g. `status=active`)

---

## `init`

Scaffold config or v2 rule test files.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl init config` | Create `.wazctl.yaml` (mode `0600`) | `-p, --path` (default `.wazctl.yaml`), `--force` |
| `wazctl init rule [name]` | Create a v2 rule test suite YAML file | `-n, --name`, `-d, --dir`, `-t, --template` (`basic\|correlation\|json\|windows`), `--author`, `--rule-id`, `--from-file`, `--from-rule`, `--stdout`, `--schema`, `--force` |

*(Deprecated top-level aliases `wazctl config` and `wazctl rule` still work with a deprecation notice.)*

---

## `agents` (alias: `agent`, also under `api agents`)

Manage enrolled Wazuh agents.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl agents list` | List agents enrolled in the manager | *(query flags)*, `--status <list>`, `--group <name>` |
| `wazctl agents summary` | Fleet connection, config sync, and OS summary | *(global flags)* |
| `wazctl agents outdated` | List agents older than the manager | *(query flags)* |
| `wazctl agents upgrade-status [agent-id...]` | Check WPK upgrade task results | *(global flags)* |
| `wazctl agents add` | Enroll an agent via API pre-registration or Dashboard-style deploy command | `--method` (`api\|deploy`, default `api`), `-n, --name`, `--ip` (`api`), `--os` (`deb\|rpm\|macos\|windows`), `--arch`, `--manager`, `--version`, `--group`, `--registration-password` (`deploy`), `--raw` |
| `wazctl agents key <agent-id>` | Fetch an agent's registration key | `--raw` |
| `wazctl agents remove [agent-id...]` *(aliases: `delete`, `rm`)* | Remove agents by ID or filters (`--all`) | `--all`, `--status` (default `all`), `--older-than`, `--purge`, `--q`, `-y, --yes` |
| `wazctl agents reconnect [agent-id...]` | Force agents to reconnect | `--all`, `-y, --yes` |
| `wazctl agents restart [agent-id...]` | Restart agents by ID, group, node, or all | `--group`, `--node`, `--all`, `-y, --yes` |
| `wazctl agents upgrade [agent-id...]` | Upgrade agents via WPK | `--all`, `--version`, `--force`, `-y, --yes` |

---

## `groups` (alias: `group`)

Manage agent groups and centralized `agent.conf`.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl groups list` | List agent groups | *(query flags)*, `--groups <list>` |
| `wazctl groups create <group-id>` | Create a new agent group | *(global flags)* |
| `wazctl groups delete <group-id...>` *(alias: `rm`)* | Delete one or more agent groups | `-y, --yes` |
| `wazctl groups agents <group-id>` | List agents in a group | *(query flags)*, `--status <list>` |
| `wazctl groups assign <group-id> <agent-id...>` | Assign agent(s) to a group | `--force-single-group` |
| `wazctl groups unassign <group-id> <agent-id...>` | Remove agent(s) from a group | *(global flags)* |
| `wazctl groups config get <group-id>` | Fetch a group's `agent.conf` | `--raw` |
| `wazctl groups config put <group-id>` | Upload a group's `agent.conf` XML | `-f, --file <path\|->` *(required)* |

---

## `rules`

Inspect and manage Wazuh detection rules.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl rules list` | List loaded rules | *(query flags)*, `--id <int,...>`, `--status`, `--group`, `--level`, `--filename <list>`, `--dir` |
| `wazctl rules files` | List rule files | *(query flags)*, `--status`, `--filename <list>`, `--dir` |
| `wazctl rules get <filename>` | Fetch contents of a rule file | `--dir`, `--raw` |
| `wazctl rules put <filename>` | Upload a custom rule XML file | `-f, --file <path\|->` *(required)*, `--dir`, `--overwrite` |
| `wazctl rules delete <filename>` *(alias: `rm`)* | Delete a custom rule file | `--dir`, `-y, --yes` |

---

## `decoders` (alias: `decoder`)

Inspect and manage Wazuh log decoders.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl decoders list` | List loaded decoders | *(query flags)*, `--name <list>`, `--status`, `--filename <list>`, `--dir` |
| `wazctl decoders files` | List decoder files | *(query flags)*, `--status`, `--filename <list>`, `--dir` |
| `wazctl decoders get <filename>` | Fetch contents of a decoder file | `--dir`, `--raw` |
| `wazctl decoders put <filename>` | Upload a custom decoder XML file | `-f, --file <path\|->` *(required)*, `--dir`, `--overwrite` |
| `wazctl decoders delete <filename>` *(alias: `rm`)* | Delete a custom decoder file | `--dir`, `-y, --yes` |

---

## `lists` (alias: `cdb-lists`)

Inspect and manage Wazuh CDB lookup lists.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl lists list` | List CDB lists and entry counts | *(query flags)*, `--filename <list>`, `--dir` |
| `wazctl lists files` | List CDB list files | *(query flags)*, `--filename <list>`, `--dir` |
| `wazctl lists get <filename>` | Fetch contents of a CDB list file | `--raw` |
| `wazctl lists put <filename>` | Upload a CDB list file | `-f, --file <path\|->` *(required)*, `--overwrite` |
| `wazctl lists delete <filename>` *(alias: `rm`)* | Delete a CDB list file | `-y, --yes` |

---

## `logtest`

Evaluate raw log events against Wazuh decoders and rules.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl logtest run` | Run a log event through `PUT /logtest` | `-e, --event`, `-f, --file <path\|->`, `--format` (default `syslog`), `--location` (default `wazctl`), `--token` |
| `wazctl logtest end <token>` | Close a stateful logtest session | *(global flags)* |

---

## `manager`

Inspect and manage the Wazuh manager.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl manager status` | Show manager daemon statuses | *(global flags)* |
| `wazctl manager info` | Show manager metadata and version | *(global flags)* |
| `wazctl manager logs` | Fetch recent `ossec.log` entries | *(query flags)*, `--tag`, `--level` (`info\|error\|warning\|debug`) |
| `wazctl manager config get` | Fetch `ossec.conf` | `--section`, `--field`, `--raw` |
| `wazctl manager config validate` | Validate current manager configuration | *(global flags)* |
| `wazctl manager config update` | Upload new `ossec.conf` XML | `-f, --file <path\|->` *(required)*, `-y, --yes` |
| `wazctl manager restart` | Restart the Wazuh manager | `-y, --yes` |

---

## `cluster`

Inspect and manage a Wazuh cluster.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl cluster status` | Show whether clustering is enabled and running | *(global flags)* |
| `wazctl cluster nodes` | List cluster nodes | *(query flags)*, `--type` (`master\|worker`), `--nodes <list>` |
| `wazctl cluster health` | Run a cluster healthcheck | `--nodes <list>` |
| `wazctl cluster sync-status` | Check ruleset sync status across nodes | `--nodes <list>` |
| `wazctl cluster restart` | Restart all or selected cluster nodes | `--nodes <list>`, `-y, --yes` |

---

## `tasks` (alias: `task`)

Inspect asynchronous manager tasks.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl tasks list` | List asynchronous task statuses | *(query flags)*, `--tasks <list>`, `--agents <list>`, `--command`, `--node`, `--module`, `--status` |

---

## `user` (alias: `users`)

Manage Wazuh manager and OpenSearch Indexer users.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl user list` | List Wazuh manager users | *(query flags)*, `--ids <list>` |
| `wazctl user add` | Create a Wazuh or Indexer user | `-u, --username` *(required)*, `-c, --component` (`wazuh\|indexer`, *required*), `--password-stdin`, `-p, --password`, `-r, --role <list>` *(required for indexer)* |
| `wazctl user update <user-id>` | Update a Wazuh user's password | `--password-stdin`, `-p, --password` |
| `wazctl user delete <user-id...>` *(alias: `rm`)* | Delete Wazuh user(s) by ID | `-y, --yes` |
| `wazctl user whoami` | Show authenticated user & optional policies | `--policies` |
| `wazctl user role assign <user-id> <role-id...>` | Assign RBAC role(s) to a user | *(global flags)* |
| `wazctl user role remove <user-id> <role-id...>` | Remove RBAC role(s) from a user | *(global flags)* |

---

## `rbac`

Manage Wazuh RBAC roles and policies.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl rbac roles list` *(alias: `role`)* | List RBAC roles | *(query flags)*, `--ids <list>` |
| `wazctl rbac roles create <name>` | Create an RBAC role | *(global flags)* |
| `wazctl rbac roles delete <role-id...>` *(alias: `rm`)* | Delete RBAC role(s) by ID | `-y, --yes` |
| `wazctl rbac roles policy assign <role-id> <policy-id...>` | Attach policies to a role | *(global flags)* |
| `wazctl rbac roles policy remove <role-id> <policy-id...>` | Detach policies from a role | *(global flags)* |
| `wazctl rbac policies list` *(alias: `policy`)* | List RBAC policies | *(query flags)*, `--ids <list>` |
| `wazctl rbac policies create` | Create an RBAC policy | `--name` *(required)*, `--actions <list>` *(required)*, `--resources <list>` *(required)*, `--effect` (`allow\|deny`, default `allow`) |
| `wazctl rbac policies delete <policy-id...>` *(alias: `rm`)* | Delete RBAC policy/policies by ID | `-y, --yes` |

---

## `api`

Direct HTTP access to any Wazuh Manager API endpoint (plus backwards-compatible `api agents`).

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl api request <METHOD> <path>` | Send an authenticated raw HTTP request | `-q, --query <k=v>` (repeatable), `-d, --data`, `-f, --file <path\|->`, `--content-type`, `--raw` |
| `wazctl api agents ...` | Alias for `wazctl agents ...` | *(same as `agents`)* |

---

## `test`

Test authentication, validate rule test suites offline, and execute rule tests against `wazuh-logtest`.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl test auth` | Authenticate and print raw JWT (or structured info) | `--info` |
| `wazctl test validate <file\|dir...>` | Validate v2 rule test YAML/JSON and XML/CDB fixtures offline | *(global flags)* |
| `wazctl test rule <file\|dir...>` *(alias: `rules`)* | Run v2 rule test suites against `wazuh-logtest` | `--deploy`, `--validate-only`, `--filter <regex>`, `--fail-fast`, `--junit <path>` |

---

## `localenv`

Manage a local single-node Wazuh Docker environment.

| Command | Description | Flags |
| --- | --- | --- |
| `wazctl localenv docker start` | Clone `wazuh-docker`, generate certs, start stack | `--version <tag>`, `--no-wait` |
| `wazctl localenv docker stop` | Stop containers (keep volumes and `~/.wazuh-docker`) | *(global flags)* |
| `wazctl localenv docker clean` | Stop containers, remove volumes, delete `~/.wazuh-docker` | `-y, --yes` |

*(Legacy flags `wazctl localenv docker --start|--stop|--clean` remain supported.)*

---

## `completion` & `help`

- `wazctl completion [bash|zsh|fish|powershell]`: generate shell completion scripts.
- `wazctl help [command]`: display help for any command.
