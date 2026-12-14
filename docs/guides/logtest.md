# Interactive Logtest

`wazctl logtest` wraps Wazuh's `PUT /logtest` and `DELETE /logtest/sessions/{token}` API endpoints so you can evaluate raw log events against your manager's decoders and rules directly from the terminal — without SSHing into the manager host to run `wazuh-logtest`.

![wazctl logtest run and rules files demo](../assets/demo-logtest.gif)

!!! tip "Looking for repeatable automated tests?"
    `wazctl logtest` is ideal for ad-hoc exploration and debugging. For versioned, repeatable test suites with assertions, temporary fixture deployment, and JUnit XML reports, see the [Rule Testing Framework (v2)](../rule-testing/overview.md).

---

## Running a Single Event (`logtest run`)

You can supply the event in three ways: inline via `-e/--event`, from a file via `-f/--file`, or piped through `stdin`.

=== "Inline (`-e`)"

    ```bash
    wazctl logtest run -o yaml -e \
      "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"
    ```

=== "Stdin"

    ```bash
    echo '{"srcip":"198.51.100.7","action":"blocked","user":"alice"}' | \
      wazctl logtest run --format json -o yaml
    ```

=== "From a file (`-f`)"

    ```bash
    wazctl logtest run -f ./sample-event.json --format json --location /var/log/app.json
    ```

### Flags on `wazctl logtest run`

| Flag | Default | Description |
| --- | --- | --- |
| `-e, --event <str>` | `""` | Raw log line / event string (mutually exclusive with `-f`). |
| `-f, --file <path\|->` | `""` | Read event from file or `-` for stdin (mutually exclusive with `-e`). |
| `--format <fmt>` | `syslog` | Wazuh `log_format` value (e.g. `syslog`, `json`, `audit`, `eventchannel`, `snort-full`, `squid`, `multi-line`). |
| `--location <loc>` | `wazctl` | Source location reported to `wazuh-logtest` (e.g. `/var/log/auth.log`, `EventChannel`). |
| `--token <token>` | `""` | Reuse an existing stateful `logtest` session token. |

---

## Stateful Sessions (Testing Correlation Rules)

Every call to `wazctl logtest run` returns a session `token` in `.data.token`. Passing that token to subsequent calls preserves rule history and frequency counters inside the same `wazuh-logtest` session:

```bash
EVENT="Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.42 port 22 ssh2"

# 1. Start a session and capture the token
TOKEN=$(wazctl logtest run -e "$EVENT" | jq -r '.data.token')

# 2. Replay additional events inside the same session
for i in 2 3 4 5; do
  wazctl logtest run --token "$TOKEN" -e "$EVENT" -o yaml
done

# 3. Close the session when done so the manager's session pool stays free
wazctl logtest end "$TOKEN"
```

!!! warning "Always close long-lived sessions"
    Wazuh caps the number of concurrent `wazuh-logtest` sessions (`max_sessions` in `ossec.conf`, default 64). Call `wazctl logtest end <token>` when finished with manual stateful testing. Note that `wazctl test rule` closes sessions automatically after each case.

---

## Reading the Output

A typical YAML response (`-o yaml`) includes:

- `data.token` — session token for stateful reuse
- `data.alert` — `true` if the matched rule's level meets the alert threshold (`log_alert_level`)
- `data.codemsg` — engine status code (negative values indicate an error)
- `data.messages` — diagnostic messages from `wazuh-logtest` (including rule compilation warnings)
- `data.output.predecoder` — parsed syslog header (`program_name`, `hostname`, `timestamp`)
- `data.output.decoder` — matched decoder (`name`, `parent`)
- `data.output.rule` — matched rule (`id`, `level`, `description`, `groups`, `firedtimes`, `mitre`)
- `data.output.data` — extracted fields (e.g. `srcip`, `dstuser`, or nested JSON maps like `win.system.eventID`)
