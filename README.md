<div align="center">
  <h1>Under Heavy Construction</h1>
  <p><strong>This project is a work in progress and still very infant. Expect bugs, and breaking changes!</strong></p>
</div>

# wazctl - Your Wazuh Command-Line Companion

[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Docs](https://img.shields.io/badge/Docs-MkDocs%20Material-526CFE?logo=materialformkdocs&logoColor=white)](docs/index.md)
[![Contributing](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

`wazctl` is a powerful, intuitive command-line interface (CLI) designed to streamline your interactions with the Wazuh Security Platform. Whether you're managing agents, testing new rules, or automating security tasks, `wazctl` is the tool you need to get the job done efficiently.

wazctl is built using [wasabi](https://github.com/adversitydotdev/wasabi), our Wazuh API SDK, auto-generated from the Wazuh OpenAPI specification.

<p align="center">
  <img src="assets/demo-overview.gif" alt="wazctl overview demo — version, auth info, fleet summary, and manager status" width="880" />
</p>


## Documentation

Full documentation (built with MkDocs Material) lives in [`docs/`](docs/index.md) and is published to [GitHub Pages](https://adversitydotdev.github.io/wazctl/):

- **Getting Started:** [Installation](docs/getting-started/installation.md) · [Quickstart](docs/getting-started/quickstart.md) · [Configuration](docs/getting-started/configuration.md) · [Wazuh Compatibility](docs/getting-started/wazuh-compatibility.md) · [Local Docker Environment](docs/getting-started/local-environment.md)
- **CLI Guides:** [Output & Queries](docs/guides/output-and-queries.md) · [Agents](docs/guides/agents.md) · [Groups & `agent.conf`](docs/guides/groups.md) · [Rules, Decoders & CDB Lists](docs/guides/rulesets.md) · [Logtest](docs/guides/logtest.md) · [Manager, Cluster & Tasks](docs/guides/manager-and-cluster.md) · [Users & RBAC](docs/guides/users-and-rbac.md) · [Direct API Requests](docs/guides/raw-api.md)
- **Rule Testing (v2):** [Overview](docs/rule-testing/overview.md) · [Scaffolding & Templates](docs/rule-testing/scaffolding.md) · [Schema v2 Reference](docs/rule-testing/schema-v2.md) · [Running & CI/CD](docs/rule-testing/running-and-ci.md)
- **Reference & Contributing:** [CLI Reference](docs/reference/cli-reference.md) · [Troubleshooting](docs/reference/troubleshooting.md) · [Architecture](docs/contributing/architecture.md) · [Development & Releases](docs/contributing/development.md)

Preview the docs site locally with:

```bash
uvx --with mkdocs-material mkdocs serve
```

## Intended Functionality

The vision for `wazctl` is to provide a comprehensive toolkit for Wazuh administrators and security engineers.

  * **Simplified API Interaction:** Authenticate and interact with the Wazuh API using simple commands, abstracting away the complexities of direct API calls.
  * **Agent Management:** Manage the lifecycle of your Wazuh agents directly from your terminal. The tool currently supports listing agents, with plans to expand to other management functions.
  * **Rule Testing Framework:** Scaffold, validate offline, and execute deterministic test suites for your Wazuh rules and decoders using `wazuh-logtest`. Define positive, negative, and stateful correlation test cases in versioned YAML files with structured assertions and JUnit XML reporting for CI.
  * **Effortless Configuration:** Quickly generate the configuration files needed to connect `wazctl` to your Wazuh manager.

## Installation

Prebuilt binaries for Linux and macOS (amd64/arm64) are attached to each
[GitHub release](https://github.com/adversitydotdev/wazctl/releases). The
`checksums.txt` file is signed with cosign; verify with:

```bash
cosign verify-blob --key cosign.pub --bundle checksums.txt.sigstore.json checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Or install with `go install`:

```bash
go install github.com/adversitydotdev/wazctl@latest
```

Make sure your `$(go env GOPATH)/bin` directory is in your system's `PATH`.

## Wazuh compatibility

Each wazctl release is built for **one** Wazuh version: the version of
[wasabi](https://github.com/adversitydotdev/wasabi) it uses. wasabi's version
is the Wazuh version it was generated from. `wazctl --version` shows it:

```
wazctl version 0.6.0 (built for Wazuh 4.12.0)
```

| Your Wazuh server | Status |
| --- | --- |
| same version wazctl is built for | Supported. CI runs wazctl against a real `wazuh-manager` of exactly this version |
| newer, same major | Usually works, but not guaranteed. Wazuh sometimes changes APIs within a major. wazctl prints a warning |
| older | Not supported. wazctl prints a warning, and some commands may fail |
| different major | Not supported. wazctl prints a warning |

**Pick the newest wazctl release built for a Wazuh version `<=` your
server's version.** Release notes state the Wazuh version for each release.
`go install ...@latest` gives you the newest wazctl, which targets the newest
supported Wazuh.

wasabi upgrades (Dependabot PRs in the `wasabi` group) are never
auto-merged. They are merged only after CI passes, including the integration
tests against a `wazuh-manager` of the new wasabi version. Merging one changes
the Wazuh version that wazctl supports.

## Getting Started

Getting up and running with `wazctl` is easy.

### 1. Create a Configuration File

First, you need to tell `wazctl` how to connect to your Wazuh manager. Generate a configuration file with the `init config` command.

```bash
wazctl init config
```

This will create a `.wazctl.yaml` file (mode `0600`) in your current directory with the following structure:

```yaml
wazuh:
  endpoint: your-instance.com
  port: "55000"
  protocol: https
  wuiPassword: password
  wuiUsername: wui
  httpDebug: false
  # Set to true only for self-signed certificates (e.g. local Docker).
  skipTlsVerify: false
indexer:
  endpoint: your-instance.com
  port: "9200"
  protocol: https
  indexerPassword: password
  indexerUsername: wui
  httpDebug: false
  skipTlsVerify: false
local:
  repoVersion: "v4.12.0" # include the leading 'v'
```

Edit this file with your Wazuh API credentials and endpoint details. `wazctl` looks for config in (first found wins): `--config` / `WAZCTL_CONFIG`, `.wazctl.yaml`, `~/.wazctl.yaml`, `~/.config/wazctl.yaml`.

Any field can also be set or overridden via environment variables (and you can run completely without a config file in CI):

- `WAZCTL_CONFIG`
- `WAZCTL_ENDPOINT`, `WAZCTL_PORT`, `WAZCTL_PROTOCOL`, `WAZCTL_USERNAME`, `WAZCTL_PASSWORD`, `WAZCTL_SKIP_TLS_VERIFY`, `WAZCTL_HTTP_DEBUG`
- `WAZCTL_INDEXER_ENDPOINT`, `WAZCTL_INDEXER_PORT`, `WAZCTL_INDEXER_PROTOCOL`, `WAZCTL_INDEXER_USERNAME`, `WAZCTL_INDEXER_PASSWORD`, `WAZCTL_INDEXER_SKIP_TLS_VERIFY`, `WAZCTL_INDEXER_HTTP_DEBUG`
- `WAZCTL_LOCAL_REPO_VERSION`

### 2. Test Your Connection

Verify that your credentials are correct by running the `test auth` command.

```bash
wazctl test auth
```

If successful, this will print a JWT token to your console, confirming that
`wazctl` can authenticate with your Wazuh manager.

### 3. Interact with the API

You can now use `wazctl` to interact with the Wazuh API. For example, to list
your connected agents:

```bash
wazctl api agents list
```

This command fetches and displays all agents enrolled in the manager. You can filter by status or group, switch output formats (`-o table|json|yaml`), and inspect loaded detection rules:

<p align="center">
  <img src="assets/demo-agents.gif" alt="wazctl agents list, filtered queries, and rules list demo" width="880" />
</p>

### 4. Scaffold a Rule Test

To create a new v2 rule test suite, use the `init rule` command. You can pass a positional name or `-n/--name`, pick a starter template (`basic`, `correlation`, `json`, or `windows`), or scaffold directly from a local rule XML file (`--from-file`) or an existing rule on your manager (`--from-rule`):

```bash
wazctl init rule ssh_invalid_user
# Or scaffold a stateful brute-force correlation suite into a directory:
wazctl init rule ssh_bruteforce --template correlation --dir tests/
# Or scaffold from an existing local XML file or live manager rule:
wazctl init rule custom_test --from-file ./rules/100100-custom.xml
wazctl init rule sshd_5710_test --from-rule 5710
```

`wazctl init rule ssh_invalid_user` generates `ssh_invalid_user.yaml` with an inline JSON Schema hint (for VS Code / JetBrains autocomplete), valid `<group><rule>` XML, and both positive and negative `wazuh-logtest` cases:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/adversitydotdev/wazctl/master/models/schemas/rules/v2/schema.json
schemaVersion: 2
name: ssh_invalid_user
description: Verify custom SSH invalid-user rule matches invalid logins and ignores accepted logins
rules:
  - name: ssh_invalid_user.xml
    content: |
      <group name="local,sshd,">
        <rule id="100100" level="5">
          <if_sid>5710</if_sid>
          <description>Custom alert: SSH login attempt for invalid user from $(srcip)</description>
        </rule>
      </group>
defaults:
  logFormat: syslog
  location: /var/log/auth.log
cases:
  - name: invalid_user_triggers_custom_rule
    description: Failed SSH login for a non-existent user matches rule 100100
    events:
      - 'Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2'
    expect:
      alert: true
      decoder:
        name: sshd
      rule:
        id: "100100"
        level: 5
        groupsContains:
          - local
          - sshd
      data:
        srcip: 203.0.113.10
  - name: accepted_publickey_does_not_trigger
    description: Legitimate SSH publickey authentication must not fire rule 100100
    events:
      - 'Dec 13 10:00:05 host sshd[12346]: Accepted publickey for alice from 203.0.113.10 port 51235 ssh2'
    expect:
      decoder:
        name: sshd
      rule:
        notId: "100100"
```

Validate your test files and referenced XML/CDB fixtures offline, then execute them against your Wazuh manager's `logtest` engine (`--deploy` temporarily uploads declared `rules`, `decoders`, and `lists` fixtures and cleans them up automatically afterward):

```bash
wazctl test validate ssh_invalid_user.yaml -o table
wazctl test rule ssh_invalid_user.yaml --deploy -o table
# In CI, run an entire directory and export JUnit XML:
wazctl test rule ./tests/ --deploy --junit report.xml
```

Use `wazctl init rule --schema` to print the embedded v2 JSON Schema, `--stdout` to preview without writing a file, or `--force` to overwrite an existing file.

<p align="center">
  <img src="assets/demo-rule-testing.gif" alt="wazctl v2 rule test scaffolding, offline validation, logtest execution, and JUnit XML export demo" width="880" />
</p>

## Local environment (Docker) setup

You can run a full Wazuh single-node stack in Docker for development or testing. Config is **optional** for starting the local env: you can run `wazctl localenv docker --start` with no config file; wazctl will use default values (e.g. the Wazuh Docker repo version matching the Wazuh version wazctl is built for).

### Prerequisites

- **Docker** and **Docker Compose** installed and running
- **Git** (used to clone the [wazuh-docker](https://github.com/wazuh/wazuh-docker) repository)

### Config for localenv

| Scenario | Config required? | What to set |
|----------|------------------|-------------|
| Start/stop/clean local stack | No | Omit config or use defaults. If you have a config file, the `local` section is used. |
| Use wazctl against the local stack (e.g. `test auth`, `api agents list`) | Yes | Create and edit `.wazctl.yaml` so the **wazuh** section points at your local instance. |

**Optional: pin Wazuh Docker version**

If you create a config file (e.g. `wazctl init config`), you can set the Wazuh Docker repo version under `local`:

```yaml
local:
  repoVersion: "v4.12.0"   # must include the leading 'v'; used by localenv docker --start
```

If you omit config or leave `local.repoVersion` unset, wazctl uses the Wazuh version it is built for (see `wazctl --version`).

**After the stack is running: point wazctl at it**

To run `wazctl test auth`, `wazctl api agents list`, etc. against your local stack, set the **wazuh** section to the manager API (typically HTTPS on localhost, port 55000). The single-node Docker deployment uses default credentials; use the same in your config or the credentials you configured in the stack:

```yaml
wazuh:
  endpoint: localhost
  port: "55000"
  protocol: https
  wuiUsername: admin
  wuiPassword: SecretPassword
  skipTlsVerify: true
  httpDebug: false
```

Place this in `.wazctl.yaml` in your project dir, or in `~/.wazctl.yaml` / `~/.config/wazctl.yaml`. Then run `wazctl test auth` to confirm connectivity.

### Where the deployment lives

- **Working directory:** `~/.wazuh-docker`
- **Single-node Compose:** `~/.wazuh-docker/single-node`

The first time you run `--start`, wazctl clones the wazuh-docker repo into `~/.wazuh-docker`, generates certificates, and brings the stack up. Later `--start` runs reuse that clone.

### Lifecycle commands

| Command | Effect |
|---------|--------|
| `wazctl localenv docker start` | Clone repo (if needed), generate certs, start the stack (`--version`, `--no-wait`). Dashboard is at **https://localhost** (user `admin`, password `SecretPassword`). |
| `wazctl localenv docker stop` | Stop containers; data and `~/.wazuh-docker` are left in place. |
| `wazctl localenv docker clean` | Stop containers, remove volumes, and delete `~/.wazuh-docker` (`-y/--yes` skips confirmation). Use this for a full reset. |

Legacy flags (`wazctl localenv docker --start|--stop|--clean`) remain supported for backwards compatibility.

### Suggested workflow: try local stack first, then add config

1. Start the local stack (no config needed):  
   `wazctl localenv docker --start`
2. Wait until the dashboard is up at https://localhost (admin / SecretPassword).
3. Create a config so wazctl can talk to it:  
   `wazctl init config`  
   Then edit `.wazctl.yaml`: set `wazuh.endpoint` to `localhost`, `wazuh.port` to `"55000"`, `wazuh.wuiUsername` / `wazuh.wuiPassword` to the dashboard credentials, and `wazuh.skipTlsVerify: true`.
4. Test:  
   `wazctl test auth`  
   `wazctl api agents list`

## CLI Reference

All commands and flags. Use `wazctl [command] --help` for details.

### Global Flags

Available on every command:

- `--config <path>`: explicit config file path (overrides default search and `WAZCTL_CONFIG`)
- `-o, --output <format>`: output format (`table`, `json`, or `yaml`; default `table`)
- `--timeout <duration>`: HTTP request timeout (default `30s`)
- `--verbose`: print verbose diagnostic output on stderr
- `--skip-version-check`: skip checking Wazuh server version compatibility

| Command | Description | Flags |
|---------|-------------|--------|
| `wazctl` | Base CLI (no default action) | `-h, --help`, `-v, --version` |
| **init** | Scaffold config or rule files | `-h, --help` |
| `wazctl init config` | Create `.wazctl.yaml` (mode `0600`) | `-p, --path`, `--force` |
| `wazctl init rule [name]` | Create a v2 rule test suite YAML file | `-n, --name`, `-d, --dir`, `-t, --template` (`basic\|correlation\|json\|windows`), `--author`, `--rule-id`, `--from-file`, `--from-rule`, `--stdout`, `--schema`, `--force` |
| **agents** (`agent`) | Manage Wazuh agents (also under `api agents`) | `-h, --help` |
| `wazctl agents list` | List agents enrolled in the manager | `--status`, `--group`, `--search`, `--sort`, `--q`, `--limit`, `--offset` |
| `wazctl agents summary` | Fleet connection, config sync, and OS summary | (global flags) |
| `wazctl agents outdated` | List agents older than the manager | `--search`, `--sort`, `--q`, `--limit`, `--offset` |
| `wazctl agents upgrade-status [id...]` | Check WPK upgrade task results | (global flags) |
| `wazctl agents add` | Enroll an agent (API pre-registration or deploy one-liner) | `--method` (`api\|deploy`, default `api`), `-n, --name`, `--ip` (`api`), `--os` (`deb\|rpm\|macos\|windows`), `--arch`, `--manager`, `--version`, `--group`, `--registration-password` (`deploy`), `--raw` |
| `wazctl agents key <id>` | Fetch an agent's registration key | `--raw` |
| `wazctl agents remove [id...]` | Remove agents by ID or filters | `--all`, `--status`, `--older-than`, `--purge`, `--q`, `-y, --yes` |
| `wazctl agents reconnect [id...]` | Force agents to reconnect | `--all`, `-y, --yes` |
| `wazctl agents restart [id...]` | Restart agents by ID, group, node, or all | `--group`, `--node`, `--all`, `-y, --yes` |
| `wazctl agents upgrade [id...]` | Upgrade agents via WPK | `--all`, `--version`, `--force`, `-y, --yes` |
| **groups** (`group`) | Manage agent groups and `agent.conf` | `-h, --help` |
| `wazctl groups list\|create\|delete` | Manage agent groups | `--groups`, query flags, `-y, --yes` |
| `wazctl groups agents <group>` | List agents in a group | `--status`, query flags |
| `wazctl groups assign\|unassign <group> <id...>` | Assign or remove agents from a group | `--force-single-group` (assign) |
| `wazctl groups config get\|put <group>` | Read or upload a group's `agent.conf` | `--raw` (get), `-f, --file` (put; `-` for stdin) |
| **rules** | Manage Wazuh detection rules | `list`, `files`, `get <file> [--raw]`, `put <file> -f <path\|-> [--overwrite]`, `delete <file>` |
| **decoders** (`decoder`) | Manage Wazuh log decoders | `list`, `files`, `get <file> [--raw]`, `put <file> -f <path\|-> [--overwrite]`, `delete <file>` |
| **lists** (`cdb-lists`) | Manage Wazuh CDB lookup lists | `list`, `files`, `get <file> [--raw]`, `put <file> -f <path\|-> [--overwrite]`, `delete <file>` |
| **logtest** | Test logs against decoders and rules | `run [-e <event> \| -f <path\|-> \| stdin] [--format] [--location] [--token]`, `end <token>` |
| **manager** | Inspect and manage the Wazuh manager | `status`, `info`, `logs [--tag] [--level]`, `config get\|validate\|update`, `restart [-y]` |
| **cluster** | Inspect and manage the Wazuh cluster | `status`, `nodes [--type] [--nodes]`, `health [--nodes]`, `sync-status [--nodes]`, `restart [--nodes] [-y]` |
| **tasks** (`task`) | Inspect async manager tasks | `list [--tasks] [--agents] [--command] [--node] [--module] [--status]` |
| **user** (`users`) | Manage users (Wazuh or Indexer) | `list`, `add`, `update <id>`, `delete <id...>`, `whoami [--policies]`, `role assign\|remove <uid> <rid...>` |
| **rbac** | Manage Wazuh RBAC roles and policies | `roles list\|create\|delete`, `roles policy assign\|remove`, `policies list\|create\|delete` |
| **api** | Direct Wazuh API access | `api request <METHOD> <path> [-q k=v] [-d body \| -f file] [--content-type] [--raw]`, `api agents ...` |
| **localenv** | Launch or manage a local Wazuh instance | `docker start [--version] [--no-wait]`, `docker stop`, `docker clean [-y]` |
| **test** | Test connectivity, validate, and run rule test suites | `test auth [--info]`, `test validate <file\|dir...>`, `test rule <file\|dir...> [--deploy] [--validate-only] [--filter] [--fail-fast] [--junit]` |
| **help** / **completion** | Help and shell completions | `bash\|zsh\|fish\|powershell` |

Config file search order: `--config` / `WAZCTL_CONFIG`, then `.wazctl.yaml` (current dir), then `~/.wazctl.yaml`, then `~/.config/wazctl.yaml`.

## Example Workflows

### First-time setup and verify connection

```bash
wazctl init config
# Edit .wazctl.yaml with your endpoint and credentials
wazctl test auth
# Expect a JWT printed on success
wazctl api agents list
```

### Local Wazuh in Docker

See **Local environment (Docker) setup** above for prerequisites, config, and directory layout.

```bash
wazctl localenv docker start
# When done:
wazctl localenv docker stop
# To remove containers and volumes:
wazctl localenv docker clean
```

### Enroll a Wazuh agent

```bash
# Dashboard-style all-in-one install + auto-enrollment (wazuh-authd, port 1515)
wazctl agents add --method deploy --os macos --name test1 --raw
wazctl agents add --method deploy --os deb --arch amd64 --name web-01 --group linux,prod -o table

# Pre-registration via manager API (POST /agents; import key with manage_agents -i)
wazctl agents add --name web-01 -o table
```

### Add a Wazuh manager user

```bash
printf '%s' "$NEW_PASS" | wazctl user add -u alice --password-stdin -c wazuh
```

### Add an Indexer user with role(s)

```bash
printf '%s' "$NEW_PASS" | wazctl user add -u bob --password-stdin -c indexer -r all_access
# -r/--role is required when component is indexer (repeatable or comma-separated)
```

### Test logs with `logtest` and inspect rule files

```bash
wazctl logtest run -o yaml -e "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"
wazctl rules files --limit 5 -o table
```

<p align="center">
  <img src="assets/demo-logtest.gif" alt="wazctl logtest run and rules files demo" width="880" />
</p>

### Scaffold, validate, and run a rule test suite

```bash
wazctl init rule ssh_bruteforce --template correlation --dir tests/
wazctl test validate tests/ -o table
wazctl test rule tests/ --deploy -o table --junit report.xml
```

## Project Roadmap

This project is under active development. Here is a look at what's done and what's planned.

  * [x] **Initial Setup Commands** (`init config`, `init rule`)
  * [x] **Authentication** (`test auth`)
  * [x] **List Wazuh Agents** (`api agents list` or `agents list`)
  * [x] **Local Docker environment** (`localenv docker --start/--stop/--clean`)
  * [x] **User management** (`user add` for Wazuh and Indexer)
  * [x] **Rule Test Execution Engine** (`wazctl test validate`, `wazctl test rule <file|dir...> --deploy --junit`)
  * [x] **Agent restart / upgrade** (`agents restart`, `agents upgrade`)
  * [x] **Agent removal** (`agents remove`)
  * [x] **Enhanced Output Formatting** (`-o json|yaml|table`)
  * [x] **Broader API Support** (`rules`, `decoders`, `lists`, `logtest`, `manager`, `cluster`, `groups`, `tasks`, `rbac`, `api request`)
  * [x] **Pre-compiled Binaries** for Linux/macOS, signed with cosign.
  * [x] **CI + automated releases** (GitHub Actions, release-please, goreleaser).
  * [ ] **Nightly integration tests** against the latest Wazuh 4.x.
  * [x] **Automated wasabi regeneration** when Wazuh ships a new release.
  ...and much more.

## How to Contribute

Contributions are what make the open-source community such an amazing place to
learn, inspire, and create. Any contributions you make are **greatly
appreciated**. This Wazuh API is huge, so this is a massive undertaking.

1.  **Fork the Project**
2.  **Create your Feature Branch** (`git checkout -b feature/AmazingFeature`)
3.  **Commit your Changes** using [Conventional Commits](https://www.conventionalcommits.org/) (`git commit -m 'feat: add some amazing feature'`). Releases and the changelog are generated from commit messages by release-please: `fix:` → patch, `feat:` → minor.
4.  **Push to the Branch** (`git push origin feature/AmazingFeature`)
5.  **Open a Pull Request**

Please feel free to open an issue with the tag "bug" or "enhancement" as well!

### Regenerating README Demos

All GIFs in `assets/` are codified as [VHS](https://github.com/charmbracelet/vhs) tapes under `demos/tapes/` and rendered against the local deterministic mock server (`demos/mockserver`) using the real `wazctl` binary — no live Wazuh instance or credentials required:

```bash
./scripts/generate-demos.sh           # regenerate all GIFs into assets/
./scripts/generate-demos.sh overview  # regenerate a single tape
```

## License

Distributed under the MIT License. See the `LICENSE` file in the original
repository for more information. The copyright notice in the source files
indicates it is available under a permissive license.
