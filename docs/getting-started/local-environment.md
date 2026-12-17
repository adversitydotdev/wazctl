# Local Docker Environment

`wazctl localenv docker` lets you spin up, stop, and reset a complete single-node Wazuh stack (Manager, Indexer, and Dashboard) locally using the official [`wazuh/wazuh-docker`](https://github.com/wazuh/wazuh-docker) repository.

This is ideal for developing custom rules/decoders, running `wazctl test rule --deploy`, and experimenting safely without touching a shared cluster.

---

## Prerequisites

Before running `wazctl localenv docker start`, make sure the following are installed and available on your `PATH`:

- **Git** (`git`)
- **Docker** (`docker`, with daemon running)
- **Docker Compose v2** (`docker compose version`)

!!! tip "Memory & Linux `vm.max_map_count`"
    Wazuh's OpenSearch Indexer requires sufficient memory (at least **4 GB** allocated to Docker) and on Linux hosts `vm.max_map_count` set to at least `262144`:
    ```bash
    sudo sysctl -w vm.max_map_count=262144
    ```

---

## Configuration Requirements

| Scenario | Config file required? | Details |
| --- | --- | --- |
| Start / stop / clean the Docker stack | **No** | If no `.wazctl.yaml` exists, `wazctl` defaults to the latest Wazuh version it targets (`v5.0.0`). |
| Run `wazctl` API commands against the local stack | **Yes** (or `WAZCTL_*` env vars) | Point the `wazuh` (and optionally `indexer`) section at `localhost`. |

### Optional: Pin the `wazuh-docker` Version

You can specify either a Wazuh 5.x or 4.x version tag in three ways (highest precedence first):

1. CLI flag: `wazctl localenv docker start --version v5.0.0` (or `--version v4.14.3`)
2. Environment variable: `WAZCTL_LOCAL_REPO_VERSION=v5.0.0`
3. Config file:
   ```yaml
   local:
     repoVersion: "v5.0.0"
   ```

If none of these are set, `wazctl` defaults to `v5.0.0` (`"v" + SupportedWazuhVersion`).

---

## Lifecycle Commands

### Start the Stack

```bash
# Default (Wazuh 5.0.0)
wazctl localenv docker start

# Or spin up a Wazuh 4.x stack instead
wazctl localenv docker start --version v4.14.3
```

What happens under the hood:

1. Verifies `git`, `docker`, and `docker compose` are available.
2. Clones `https://github.com/wazuh/wazuh-docker.git` (single branch at the requested tag) into **`~/.wazuh-docker`** if not already present. If an existing checkout is on a different tag, `wazctl` prints a warning on `stderr`.
3. Bootstraps TLS certificates and credentials according to the target major:
   - **Wazuh 5.x:** generates the CA and service TLS certificates (`root-ca`, `wazuh.indexer`, `admin`, `wazuh.manager-remoted`, `wazuh.manager-apid`, `wazuh.dashboard`), applies container-required ownership/modes without needing `sudo`, and generates random policy-compliant credentials in `~/.wazuh-docker/single-node/config/credentials/{indexer,manager,dashboard}.env` (preserving existing credentials on restart).
   - **Wazuh 4.x:** runs `docker compose -f generate-indexer-certs.yml run --no-TTY --rm generator` if `config/wazuh_indexer_ssl_certs/admin.pem` does not exist yet.
4. Runs `docker compose up -d` in `~/.wazuh-docker/single-node`.
5. Waits for `wazuh.dashboard` to become ready (up to 3 minutes) via Docker healthcheck / dashboard logs.

Flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--version <tag>` | config or `v5.0.0` | `wazuh-docker` git tag to clone (e.g. `v5.0.0`, `v4.14.3`). |
| `--no-wait` | `false` | Return immediately after `docker compose up -d` without waiting for the dashboard to become ready. |

Once running, `wazctl` prints the login URL (`https://localhost`) and credentials:

- **Wazuh 5.x:** prints the generated Dashboard (`admin`) and Server API (`wazuh`) passwords (also saved in `~/.wazuh-docker/single-node/config/credentials/`).
- **Wazuh 4.x:** Dashboard `admin` / `SecretPassword` and Server API `wazuh-wui` / `MyS3cr37P450r.*-`.

### Stop the Stack

Stops containers while preserving Docker volumes, certificates, and `~/.wazuh-docker`:

```bash
wazctl localenv docker stop
```

### Clean (Full Reset)

Stops containers, removes all Docker volumes (`docker compose down -v`), and deletes `~/.wazuh-docker`:

```bash
wazctl localenv docker clean
# Skip interactive confirmation:
wazctl localenv docker clean -y
```

!!! note "Legacy flag syntax"
    The older flag forms `wazctl localenv docker --start`, `--stop`, and `--clean` remain supported for backwards compatibility, though the subcommands (`start`, `stop`, `clean`) are preferred.

---

## Pointing `wazctl` at Your Local Stack

After starting a **Wazuh 5.0** local stack, copy the generated API (`wazuh`) and Indexer (`admin`) passwords printed by `wazctl localenv docker start` into `.wazctl.yaml`:

```yaml
wazuh:
  endpoint: localhost
  port: "55000"
  protocol: https
  wuiUsername: wazuh
  wuiPassword: <WAZUH_MANAGER_API_PASSWORD from manager.env>
  skipTlsVerify: true
  httpDebug: false
indexer:
  endpoint: localhost
  port: "9200"
  protocol: https
  indexerUsername: admin
  indexerPassword: <WAZUH_INDEXER_ADMIN_PASSWORD from indexer.env>
  skipTlsVerify: true
  httpDebug: false
local:
  repoVersion: "v5.0.0"
```

For **Wazuh 4.x** (`--version v4.14.3`), use `wuiUsername: wazuh-wui`, `wuiPassword: MyS3cr37P450r.*-`, and `indexerPassword: SecretPassword`.

Verify connectivity:

```bash
wazctl test auth --info
wazctl manager status -o table
```

---

## Directory Layout

- **Repository clone:** `~/.wazuh-docker`
- **Compose directory:** `~/.wazuh-docker/single-node`
- **Wazuh 5.x certs & credentials:** `~/.wazuh-docker/single-node/config/{root-ca,wazuh_manager,wazuh_indexer,wazuh_dashboard}/certs/` and `~/.wazuh-docker/single-node/config/credentials/`
- **Wazuh 4.x certs:** `~/.wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/`

Because `~/.wazuh-docker` is a standard `wazuh-docker` checkout, you can also run `docker compose logs -f` directly inside `~/.wazuh-docker/single-node` whenever you need deeper container debugging.
