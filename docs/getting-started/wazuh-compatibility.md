# Wazuh Compatibility

`wazctl` uses independent semantic versioning and supports a **range** of Wazuh 4.x releases (`MinSupportedWazuhVersion` through the [`wasabi`](https://github.com/adversitydotdev/wasabi) version pinned in `go.mod`). A single `wazctl` binary can manage clusters on different supported Wazuh versions without switching binaries.

You can check which Wazuh range your binary supports at any time:

```bash
wazctl --version
# wazctl version 0.9.0 (Wazuh 4.12.0-4.14.1)
```

---

## Compatibility Contract

| Your Wazuh Server Version | Support Status | CLI Behavior |
| --- | --- | --- |
| **Within range** (`min <= server <= max`) | **Supported.** CI runs integration tests against live `wazuh/wazuh-manager` containers at both the minimum and maximum supported versions. | No warning. |
| **Newer than max, same major** (`server > max`, same major) | **Best effort.** Usually works, though Wazuh occasionally changes API schemas or parameters within a major release. | Prints a warning on `stderr`. |
| **Older than min, same major** (`server < min`) | **Not supported.** Newer endpoints or query parameters may fail. | Prints a warning on `stderr`. |
| **Different major** (`server.major != max.major`) | **Not supported.** | Prints a warning on `stderr`. |

---

## Automatic Version Checking

Whenever `wazctl` initializes a manager API client, it queries `GET /` (`GetServerInfo`) on a best-effort basis and compares the server's `api_version` against `wazctl`'s supported range:

- Warnings are written to **`stderr`** (never `stdout`), so piping JSON/YAML output to `jq` or `yq` stays clean.
- If the version check request itself fails, `wazctl` does not block your command.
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
  "supported_range": "4.12.0-4.14.1",
  "supported_version": "4.14.1",
  "warning": "Wazuh 4.15.0 is newer than the latest version this wazctl is tested against (4.14.1); this usually works, but Wazuh sometimes changes its API within a major. A newer wazctl may be available"
}
```

### Suppressing the Version Check

Pass `--skip-version-check` on any command to skip the extra `GET /` round-trip and silence compatibility warnings (useful in tight loops, restricted RBAC setups without `manager:read` root access, or air-gapped scripts):

```bash
wazctl --skip-version-check agents list -o table
```

---

## How `wasabi` Upgrades Work

`wazctl` tracks Wazuh releases via `wasabi` while keeping backward compatibility across its declared 4.x range:

1. Dependabot opens a PR in the `wasabi` group whenever a new `wasabi` version is published for a new Wazuh release.
2. `wasabi` PRs are **never auto-merged**.
3. The CI `integration` matrix boots live `wazuh/wazuh-manager` containers for **both** the minimum supported Wazuh version (`4.12.0`) and the new `wasabi` version from `go.mod`, and runs the full integration test suite (`go test -tags integration ./integration/`) against both.
4. Only after unit tests, linting, and both live integration runs pass is the upgrade merged and released.
