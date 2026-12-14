# Configuration

`wazctl` supports YAML configuration files, environment variable overrides, and completely fileless (environment-only) execution for CI/CD environments.

---

## Config File Search Order

When loading configuration, `wazctl` checks sources in the following precedence order (**first file found wins**, then environment variables override individual fields):

1. `--config <path>` global CLI flag
2. `WAZCTL_CONFIG` environment variable
3. `.wazctl.yaml` in the current working directory
4. `~/.wazctl.yaml`
5. `~/.config/wazctl.yaml`

A leading `~/` in `--config` or `WAZCTL_CONFIG` is expanded to the current user's home directory.

!!! note "Explicit paths must exist"
    If you pass `--config` or set `WAZCTL_CONFIG`, that exact file **must** exist and be valid YAML. `wazctl` will not fall back to default search locations when an explicit path is given.

!!! note "Fileless / env-only mode"
    If no config file is found in any default location, `wazctl` still succeeds if at least one `WAZCTL_*` override environment variable is set. When an endpoint is configured without a protocol or port, `wazctl` fills in defaults automatically (`https` + `55000` for Wazuh, `https` + `9200` for Indexer).

---

## Scaffolding a Config File

Generate a starter configuration file with:

```bash
wazctl init config
```

Flags:

| Flag | Default | Description |
| --- | --- | --- |
| `-p, --path` | `.wazctl.yaml` | Destination path for the generated config file (parent directories are created with mode `0750`). |
| `--force` | `false` | Overwrite an existing file. Without `--force`, `wazctl` atomically refuses to overwrite (`O_EXCL`). |

The generated file is written with permissions **`0600`** (owner read/write only) because it holds API credentials.

---

## Full `.wazctl.yaml` Reference

```yaml
wazuh:
  endpoint: your-instance.com
  port: "55000"
  protocol: https
  wuiUsername: wui
  wuiPassword: password
  httpDebug: false
  # Set to true only for self-signed certificates (e.g. local Docker).
  skipTlsVerify: false

indexer:
  endpoint: your-instance.com
  port: "9200"
  protocol: https
  indexerUsername: wui
  indexerPassword: password
  httpDebug: false
  skipTlsVerify: false

local:
  repoVersion: "v4.12.0" # include the leading 'v'
```

### `wazuh` Section

Used by all Wazuh Manager API commands (`agents`, `groups`, `rules`, `decoders`, `lists`, `logtest`, `manager`, `cluster`, `tasks`, `user`, `rbac`, `api`, `test auth`, `test rule`, `init rule --from-rule`).

| YAML Key | Type | Default (when `endpoint` is set) | Description |
| --- | --- | --- | --- |
| `wazuh.endpoint` | string | *(required)* | Hostname or IP of the Wazuh manager API (without scheme or port). |
| `wazuh.port` | string | `"55000"` | TCP port of the Wazuh manager API. Quote as a string in YAML. |
| `wazuh.protocol` | string | `"https"` | Transport scheme: `http` or `https`. |
| `wazuh.wuiUsername` | string | `""` | Wazuh API username used for `POST /security/user/authenticate`. |
| `wazuh.wuiPassword` | string | `""` | Wazuh API password. |
| `wazuh.skipTlsVerify` | bool | `false` | Disable TLS certificate verification. Only enable for self-signed certs (such as local Docker). |
| `wazuh.httpDebug` | bool | `false` | Print raw HTTP request/response debug traces from the `wasabi` SDK. |

### `indexer` Section

Used by OpenSearch / Wazuh Indexer operations (currently `wazctl user add -c indexer`).

| YAML Key | Type | Default (when `endpoint` is set) | Description |
| --- | --- | --- | --- |
| `indexer.endpoint` | string | *(required for indexer commands)* | Hostname or IP of the Wazuh Indexer. |
| `indexer.port` | string | `"9200"` | TCP port of the Wazuh Indexer API. |
| `indexer.protocol` | string | `"https"` | Transport scheme: `http` or `https`. |
| `indexer.indexerUsername` | string | `""` | Indexer security API username (HTTP Basic Auth). |
| `indexer.indexerPassword` | string | `""` | Indexer security API password. |
| `indexer.skipTlsVerify` | bool | `false` | Disable TLS certificate verification for indexer requests. |
| `indexer.httpDebug` | bool | `false` | Enable HTTP debug flag in config (reserved for indexer diagnostics). |

### `local` Section

Used by `wazctl localenv docker`. Configuration is completely optional for `localenv`.

| YAML Key | Type | Default | Description |
| --- | --- | --- | --- |
| `local.repoVersion` | string | `"v" + SupportedWazuhVersion` (e.g. `"v4.12.0"`) | Git tag of [`wazuh/wazuh-docker`](https://github.com/wazuh/wazuh-docker) to clone. Must include the leading `v`. Overridden by `localenv docker start --version`. |

---

## Environment Variables

Every configuration field can be set or overridden via environment variables. Environment variables **always take precedence** over values loaded from YAML.

Boolean variables accept any value supported by Go's `strconv.ParseBool` (`1`, `t`, `T`, `TRUE`, `true`, `True`, `0`, `f`, `F`, `FALSE`, `false`, `False`). Invalid boolean strings fail fast with an error.

| Environment Variable | Overrides YAML Key | Notes |
| --- | --- | --- |
| `WAZCTL_CONFIG` | *(config file path)* | Overridden by `--config`. |
| `WAZCTL_ENDPOINT` | `wazuh.endpoint` | Enables default `https` and port `55000` if unset. |
| `WAZCTL_PORT` | `wazuh.port` | |
| `WAZCTL_PROTOCOL` | `wazuh.protocol` | `http` or `https`. |
| `WAZCTL_USERNAME` | `wazuh.wuiUsername` | |
| `WAZCTL_PASSWORD` | `wazuh.wuiPassword` | |
| `WAZCTL_SKIP_TLS_VERIFY` | `wazuh.skipTlsVerify` | Boolean. |
| `WAZCTL_HTTP_DEBUG` | `wazuh.httpDebug` | Boolean. |
| `WAZCTL_INDEXER_ENDPOINT` | `indexer.endpoint` | Enables default `https` and port `9200` if unset. |
| `WAZCTL_INDEXER_PORT` | `indexer.port` | |
| `WAZCTL_INDEXER_PROTOCOL` | `indexer.protocol` | `http` or `https`. |
| `WAZCTL_INDEXER_USERNAME` | `indexer.indexerUsername` | |
| `WAZCTL_INDEXER_PASSWORD` | `indexer.indexerPassword` | |
| `WAZCTL_INDEXER_SKIP_TLS_VERIFY` | `indexer.skipTlsVerify` | Boolean. |
| `WAZCTL_INDEXER_HTTP_DEBUG` | `indexer.httpDebug` | Boolean. |
| `WAZCTL_LOCAL_REPO_VERSION` | `local.repoVersion` | Include leading `v` (e.g. `v4.12.0`). |

---

## Common Patterns

### Managing Multiple Environments

Keep separate config files per environment and select one with `--config` or `WAZCTL_CONFIG`:

```bash
wazctl init config -p ~/.config/wazctl-dev.yaml
wazctl init config -p ~/.config/wazctl-prod.yaml

# Per-command selection
wazctl --config ~/.config/wazctl-prod.yaml agents summary -o table

# Per-shell selection
export WAZCTL_CONFIG=~/.config/wazctl-dev.yaml
wazctl agents list -o table
```

### Pure Environment Configuration in CI

Avoid writing secrets to disk in CI runners:

```bash
export WAZCTL_ENDPOINT="wazuh-ci.internal"
export WAZCTL_USERNAME="wazuh-wui"
export WAZCTL_PASSWORD="${WAZUH_API_PASSWORD}"
export WAZCTL_SKIP_TLS_VERIFY="false"

wazctl test rule ./tests/ --deploy --junit report.xml
```

### Security Best Practices

!!! warning "Protect Credentials"
    - Add `.wazctl.yaml` to `.gitignore` so credentials are never committed.
    - Keep `wazctl init config` file permissions at `0600`.
    - Leave `skipTlsVerify: false` in production and use trusted CA certificates.
    - Prefer `WAZCTL_PASSWORD` via secret managers or `--password-stdin` (for `user add` / `user update`) to avoid leaking secrets in shell history or process listings.
