# Wazuh Compatibility

`wazctl` uses independent semantic versioning and supports **both** Wazuh `4.x` (`4.12.0` through the [`wasabi/v4`](https://github.com/adversitydotdev/wasabi) version pinned in `go.mod`) **and** Wazuh `5.x` (`5.0.0` through the [`wasabi/v5`](https://github.com/adversitydotdev/wasabi) version pinned in `go.mod`). A single `wazctl` binary automatically detects the target server's major version from `GET /` and routes requests accordingly, so operators managing mixed 4.x and 5.x fleets do not need to switch binaries.

You can check which Wazuh ranges your binary supports at any time:

```bash
wazctl --version
# wazctl version 0.11.0 (Wazuh 4.12.0-4.14.3, 5.0.0)
```

---

## Compatibility Contract

| Your Wazuh Server Version | Support Status | CLI Behavior |
| --- | --- | --- |
| **Within 4.x or 5.x range** | **Supported.** CI runs integration tests against live `wazuh/wazuh-manager` containers for `4.12.0`, the pinned `wasabi/v4` release, and the pinned `wasabi/v5` release. | No warning. |
| **Newer than tested max (4.x or 5.x)** | **Best effort.** Usually works, though Wazuh occasionally changes API schemas or parameters within a major release. | Prints a warning on `stderr`. |
| **Older than min (e.g. `< 4.12.0`)** | **Not supported.** Newer endpoints or query parameters may fail. | Prints a warning on `stderr`. |
| **Unsupported major (e.g. 3.x or 6.x)** | **Not supported.** | Prints a warning on `stderr`. |

---

## Wazuh 4.x vs 5.x Command Behavior

| Command Area | Wazuh 4.x | Wazuh 5.x |
| --- | --- | --- |
| `agents`, `groups`, `user`, `rbac`, `cluster` (core), `api` | Supported via `wasabi/v4` | Supported via `wasabi/v5` |
| `manager status/info/logs/config/restart` | Calls `/manager/*` | Automatically mapped to `/cluster/{node_id}/*` and `/cluster/*` |
| `agents tokens` (`list`, `create`, `revoke`), `agents reload`, `agents scan`, `cluster reload` | Returns clear version error (`requires Wazuh >= 5.0.0`) | Supported via `wasabi/v5` |
| `rules`, `decoders`, `lists`, `logtest`, `tasks`, `agents reconnect`, `agents upgrade-status`, `agents restart --node`, `cluster sync-status` | Supported via `wasabi/v4` | Returns clear error explaining the endpoint was removed in Wazuh 5.0 |

---

## Automatic Version Checking

Whenever `wazctl` initializes a manager API client, it queries `GET /` (`GetServerInfo`) on a best-effort basis to select the matching `wasabi/v4` or `wasabi/v5` client and compare the server's `api_version` against `wazctl`'s supported ranges:

- Warnings are written to **`stderr`** (never `stdout`), so piping JSON/YAML output to `jq` or `yq` stays clean.
- If the version check request itself fails, `wazctl` does not block your command (defaulting to the v4 client).
- You can inspect the exact comparison programmatically with:

```bash
wazctl test auth --info
```

Example when targeting a manager newer than the tested range:

```json
{
  "api_version": "4.15.0",
  "authenticated": true,
  "hostname": "wazuh-manager",
  "supported_range": "4.12.0-4.14.3, 5.0.0",
  "supported_version": "5.0.0",
  "warning": "Wazuh 4.15.0 is newer than the latest 4.x version this wazctl is tested against (4.14.3); this usually works, but Wazuh sometimes changes its API within a major. A newer wazctl may be available"
}
```

### Suppressing the Version Check

Pass `--skip-version-check` on any command to skip the extra `GET /` round-trip and silence compatibility warnings (useful in tight loops or restricted RBAC setups without `manager:read` root access; note that skipping detection defaults to the v4 API layout):

```bash
wazctl --skip-version-check agents list -o table
```

---

## How `wasabi` Upgrades Work

`wazctl` tracks both Wazuh 4.x (`wasabi/v4`) and 5.x (`wasabi/v5`) releases while keeping backward compatibility across its declared ranges:

1. Dependabot opens a PR in the `wasabi` group whenever a new `wasabi/v4` or `wasabi/v5` release is published.
2. `wasabi` PRs are **never auto-merged**.
3. The CI `integration` matrix boots live `wazuh/wazuh-manager` containers for `4.12.0`, the pinned `wasabi/v4` version, and the pinned `wasabi/v5` version, and runs the full integration test suite (`go test -tags integration ./integration/`) against all three.
4. Only after unit tests, linting, and all live integration runs pass is the upgrade merged and released.
