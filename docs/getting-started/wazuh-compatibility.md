# Wazuh Compatibility

Each `wazctl` release is compiled against **one** specific Wazuh API version — the exact version of [`wasabi`](https://github.com/adversitydotdev/wasabi) (our Go SDK generated from the official Wazuh OpenAPI spec) pinned in `go.mod`.

You can check which Wazuh version your binary targets at any time:

```bash
wazctl --version
# wazctl version 0.8.0 (built for Wazuh 4.12.0)
```

---

## Compatibility Contract

| Your Wazuh Server Version | Support Status | CLI Behavior |
| --- | --- | --- |
| **Exact match** (`server == built`) | **Supported.** CI runs integration tests against a real `wazuh/wazuh-manager` container of this exact version. | No warning. |
| **Newer, same major** (`server > built`, same major) | **Best effort.** Usually works, though Wazuh occasionally changes API schemas or parameters within a major release. | Prints a warning on `stderr`. |
| **Older, same major** (`server < built`) | **Not supported.** Newer endpoints or query parameters may fail. | Prints a warning on `stderr`. |
| **Different major** (`server.major != built.major`) | **Not supported.** | Prints a warning on `stderr`. |

!!! tip "Rule of thumb"
    **Pick the newest `wazctl` release built for a Wazuh version `<=` your server's version.**
    Each GitHub release's notes identify the Wazuh version it targets.

---

## Automatic Version Checking

Whenever `wazctl` initializes a manager API client, it queries `GET /` (`GetServerInfo`) on a best-effort basis and compares the server's `api_version` against `wazctl`'s compiled target version:

- Warnings are written to **`stderr`** (never `stdout`), so piping JSON/YAML output to `jq` or `yq` stays clean.
- If the version check request itself fails, `wazctl` does not block your command.
- You can inspect the exact comparison programmatically with:

```bash
wazctl test auth --info
```

Example when targeting a newer manager:

```json
{
  "api_version": "4.13.0",
  "authenticated": true,
  "hostname": "wazuh-manager",
  "supported_version": "4.12.0",
  "warning": "Wazuh 4.13.0 is newer than the version this wazctl is built for (4.12.0); this usually works, but Wazuh sometimes changes its API within a major. A newer wazctl may be available"
}
```

### Suppressing the Version Check

Pass `--skip-version-check` on any command to skip the extra `GET /` round-trip and silence compatibility warnings (useful in tight loops, restricted RBAC setups without `manager:read` root access, or air-gapped scripts):

```bash
wazctl --skip-version-check agents list -o table
```

---

## How `wasabi` Upgrades Work

`wazctl` tracks Wazuh releases conservatively:

1. Dependabot opens a PR in the `wasabi` group whenever a new `wasabi` version is published for a new Wazuh release.
2. `wasabi` PRs are **never auto-merged**.
3. The CI `integration` job extracts the exact `wasabi` version from `go.mod`, boots `wazuh/wazuh-manager:<version>`, and runs the full integration test suite (`go test -tags integration ./integration/`) against that live container.
4. Only after unit tests, linting, and live integration tests pass is the upgrade merged and released.
