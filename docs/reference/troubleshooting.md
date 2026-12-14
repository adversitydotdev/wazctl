# Troubleshooting

Solutions to the most common configuration, TLS, authentication, rule testing, and local Docker issues.

---

## Enabling Diagnostics

When debugging connectivity or API payload issues, combine `--verbose` with `WAZCTL_HTTP_DEBUG=true`:

```bash
# Print the resolved server URL on stderr
wazctl --verbose test auth --info

# Dump full HTTP requests and responses (be careful: includes auth headers!)
WAZCTL_HTTP_DEBUG=true wazctl agents list --limit 1
```

!!! warning "Redact debug output before sharing"
    `WAZCTL_HTTP_DEBUG=true` (or `httpDebug: true` in `.wazctl.yaml`) logs raw HTTP headers, including `Authorization: Bearer ...` tokens. Always redact tokens and passwords before pasting logs into issues or chat.

---

## Configuration & Connection Issues

### `no config file found in [.wazctl.yaml ~/.wazctl.yaml ~/.config/wazctl.yaml]`

`wazctl` could not find a config file in any default path and no `WAZCTL_*` environment variables were set.

- Run `wazctl init config` to generate `.wazctl.yaml`, or
- Pass `--config /path/to/config.yaml`, or
- Export `WAZCTL_ENDPOINT`, `WAZCTL_USERNAME`, and `WAZCTL_PASSWORD`.

### `x509: certificate signed by unknown authority`

Your Wazuh manager (or local Docker stack) is serving a self-signed certificate.

- **Local Docker / dev:** set `skipTlsVerify: true` under `wazuh:` (and `indexer:` if used), or export `WAZCTL_SKIP_TLS_VERIFY=true`.
- **Production:** add your organization's CA certificate to your OS trust store rather than disabling TLS verification.

### `authentication failed: 401 Unauthorized`

- Double-check `wuiUsername` / `wuiPassword` (or `WAZCTL_USERNAME` / `WAZCTL_PASSWORD`).
- Remember that in `wazuh-docker`, the **Manager API** (`:55000`) default credentials (`wazuh-wui` / `MyS3cr37P450r.*-`) are distinct from the **Dashboard / Indexer** (`:443` / `:9200`) default credentials (`admin` / `SecretPassword`).
- Check whether `WAZCTL_USERNAME` or `WAZCTL_PASSWORD` is accidentally exported in your shell — environment variables always override `.wazctl.yaml`.

### `context deadline exceeded` (Timeouts)

The default HTTP timeout is `30s`. Some heavy operations (such as cluster-wide restarts, large WPK upgrades, or slow managers) may need a longer timeout:

```bash
wazctl --timeout 2m cluster restart -y
```

### Version Compatibility Warning on `stderr`

If you see:

```text
warning: Wazuh 4.x.y is newer/older than the version this wazctl is built for (4.12.0)...
```

See [Wazuh Compatibility](../getting-started/wazuh-compatibility.md). To silence the check for a single command, pass `--skip-version-check`.

---

## Agent & Ruleset Operations

### `agents remove --all` does not remove recently disconnected agents

Wazuh's `DELETE /agents` endpoint enforces a `7d` default for `older_than` on bulk deletions. Pass `--older-than 0s` explicitly if you intentionally want to bulk-delete recently disconnected agents:

```bash
wazctl agents remove --all --status disconnected --older-than 0s -y
```

(When passing explicit agent IDs like `wazctl agents remove 004`, `wazctl` already defaults `older_than` to `0s`.)

### `rules put` / `decoders put` / `lists put` fails because the file already exists

By default, `overwrite` is `false` to prevent accidental clobbering. Pass `--overwrite` to replace an existing file:

```bash
wazctl rules put local_rules.xml -f ./local_rules.xml --overwrite
```

### Uploaded rules work in `logtest` but do not trigger live alerts

`wazuh-logtest` reloads rule files on each new session, whereas `wazuh-analysisd` loads rules at startup. Validate your configuration and restart the manager (or cluster):

```bash
wazctl manager config validate
wazctl manager restart
```

---

## Rule Testing (`test validate` / `test rule`)

### `detected legacy v1 rule test format (ruleId/edges without schemaVersion)`

The file uses the legacy v1 format. Follow the [v1 → v2 migration table](../rule-testing/schema-v2.md#migrating-from-legacy-v1-format) or scaffold a fresh v2 file with `wazctl init rule`.

### `logtest engine error (codemsg=-1)` or rule compilation errors

Wazuh's `logtest` daemon rejected a rule/decoder fixture (for example, an invalid regex, missing parent `if_sid`, duplicate rule ID, or syntax issue that passed basic XML parsing). Inspect the `messages` printed in the error or run a single probe with `wazctl logtest run -o yaml -e "..."` to read the full diagnostic messages from `wazuh-logtest`.

### Correlation rule test never fires (`firedtimes` stays 1)

Make sure **`stateful: true`** is set on the test case! Without `stateful: true`, each repeated event runs in a separate `logtest` session, so frequency counters reset on every event:

```yaml
cases:
  - name: five_failures_trigger_correlation_rule
    stateful: true
    events:
      - event: 'Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.42 port 51234 ssh2'
        repeat: 5
    expect:
      alert: true
      rule:
        id: "100101"
```

### `warning: failed to clean up rule fixture "..."` after `--deploy`

If the manager became unreachable or returned a 403/500 during cleanup, `wazctl` prints a warning to `stderr` with the exact remote fixture filename. You can remove any leftover file manually:

```bash
wazctl rules delete <filename> -y
```

---

## Local Docker Environment (`localenv docker`)

### `timeout waiting for Wazuh dashboard to be ready`

The Wazuh stack can take more than 2 minutes on first start (while pulling images or on constrained laptops).

1. Check container status and logs:
   ```bash
   cd ~/.wazuh-docker/single-node
   docker compose ps
   docker compose logs --tail 100 wazuh.indexer wazuh.dashboard
   ```
2. Verify Docker has at least **4 GB RAM** allocated (and on Linux, `sysctl vm.max_map_count` is `>= 262144`).
3. You can also start without blocking via `wazctl localenv docker start --no-wait`.

### `warning: existing checkout at ~/.wazuh-docker is v4.x.y, requested v4.z.w`

`~/.wazuh-docker` is already cloned at an older tag. To switch tags cleanly, reset the local stack:

```bash
wazctl localenv docker clean -y
wazctl localenv docker start --version v4.12.0
```
