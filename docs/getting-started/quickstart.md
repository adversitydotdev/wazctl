# Quickstart

This walkthrough gets you from a fresh install to managing agents, running `wazuh-logtest`, and executing your first automated v2 rule test suite in about five minutes.

If you don't have a Wazuh manager handy, start a local single-node instance first with:

```bash
wazctl localenv docker start
```

See [Local Docker Environment](local-environment.md) for prerequisites and default local credentials.

---

## 1. Create a Configuration File

Scaffold a `.wazctl.yaml` file in your current working directory:

```bash
wazctl init config
```

`wazctl` creates `.wazctl.yaml` with mode `0600` (owner read/write only) to protect stored credentials. Open `.wazctl.yaml` and fill in your manager details:

```yaml
wazuh:
  endpoint: localhost       # or your-manager.example.com
  port: "55000"
  protocol: https
  wuiUsername: wazuh-wui    # or admin for local Docker
  wuiPassword: MySecretPassword
  httpDebug: false
  # Set to true ONLY for self-signed certificates (e.g. local Docker).
  skipTlsVerify: true
```

!!! tip "Running without a config file"
    In CI or ephemeral shells, you can skip `.wazctl.yaml` entirely and configure `wazctl` with `WAZCTL_ENDPOINT`, `WAZCTL_USERNAME`, and `WAZCTL_PASSWORD`. See [Configuration](configuration.md).

---

## 2. Verify Authentication and Server Version

Test connectivity and check version compatibility with `--info`:

```bash
wazctl test auth --info
```

Example output:

```json
{
  "api_version": "4.12.0",
  "authenticated": true,
  "hostname": "wazuh-manager",
  "supported_version": "4.12.0"
}
```

If you omit `--info` (and `-o`), `wazctl test auth` prints only the raw JWT token, which is convenient for piping into scripts:

```bash
TOKEN=$(wazctl test auth)
```

---

## 3. Inspect Your Manager and Agents

Check manager daemon health and get a fleet overview in tabular form:

```bash
wazctl manager status -o table
wazctl agents summary -o table
wazctl agents list --status active -o table
```

![wazctl agents list, filtered queries, and rules list demo](../assets/demo-agents.gif)

---

## 4. Evaluate a Log Line with `logtest`

Send a sample log event through the manager's live decoders and rules:

```bash
wazctl logtest run -o yaml -e \
  "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"
```

![wazctl logtest run and rules files demo](../assets/demo-logtest.gif)

---

## 5. Scaffold, Validate, and Run a Rule Test Suite

Generate a v2 rule test suite with an inline custom SSH rule plus positive and negative test cases:

```bash
wazctl init rule ssh_invalid_user
```

Validate the YAML schema and embedded XML syntax offline (no manager connection required):

```bash
wazctl test validate ssh_invalid_user.yaml -o table
```

Execute the test suite against your manager's `logtest` engine, temporarily deploying the suite's custom rule file and automatically cleaning it up afterward:

```bash
wazctl test rule ssh_invalid_user.yaml --deploy -o table
```

![wazctl v2 rule test scaffolding, offline validation, logtest execution, and JUnit XML export demo](../assets/demo-rule-testing.gif)

---

## Next Steps

- Learn every config option and env var in [Configuration](configuration.md).
- Explore [Output Formats & Queries](../guides/output-and-queries.md) to master `-o`, `--q`, `--sort`, and `--limit`.
- Dive into the [Rule Testing Framework](../rule-testing/overview.md) to test stateful correlation rules, CDB lists, and run suites in CI.
