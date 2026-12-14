# wazctl

**Your command-line companion for the Wazuh Security Platform.**

`wazctl` is a Go CLI built on [wasabi](https://github.com/adversitydotdev/wasabi) (an auto-generated Wazuh OpenAPI SDK) that streamlines day-to-day Wazuh administration, detection engineering, and CI/CD automation.

![wazctl overview demo — version, auth info, fleet summary, and manager status](assets/demo-overview.gif)

!!! warning "Active Development"
    `wazctl` is under active development. Expect rapid improvements and occasional breaking changes as new Wazuh capabilities are added. Check the [Wazuh Compatibility](getting-started/wazuh-compatibility.md) guide before upgrading.

---

## What `wazctl` Does

<div class="grid cards" markdown>

-   :material-server-network:{ .lg .middle } **Fleet & Agent Lifecycle**

    ---

    List, filter, summarize, enroll, fetch keys, reconnect, restart, WPK-upgrade, and remove Wazuh agents — plus manage centralized agent groups and `agent.conf`.

    [:octicons-arrow-right-24: Agents Guide](guides/agents.md) · [:octicons-arrow-right-24: Groups Guide](guides/groups.md)

-   :material-test-tube:{ .lg .middle } **Deterministic Rule Testing (v2)**

    ---

    Scaffold v2 YAML rule test suites from templates, local XML files, or live manager rules. Validate offline, deploy temporary fixtures with `--deploy`, assert against `wazuh-logtest`, and emit JUnit XML for CI.

    [:octicons-arrow-right-24: Rule Testing Overview](rule-testing/overview.md)

-   :material-file-code-outline:{ .lg .middle } **Rulesets & Live Logtest**

    ---

    Inspect, upload, and delete custom rules, decoders, and CDB lookup lists. Run ad-hoc or stateful `wazuh-logtest` evaluations directly from files or stdin.

    [:octicons-arrow-right-24: Rulesets Guide](guides/rulesets.md) · [:octicons-arrow-right-24: Logtest Guide](guides/logtest.md)

-   :material-shield-account:{ .lg .middle } **Operations, RBAC & Raw API**

    ---

    Inspect manager daemons, `ossec.conf`, cluster health/sync, async tasks, Wazuh & OpenSearch Indexer users, RBAC roles/policies, or call any endpoint via `wazctl api request`.

    [:octicons-arrow-right-24: Manager & Cluster](guides/manager-and-cluster.md) · [:octicons-arrow-right-24: Users & RBAC](guides/users-and-rbac.md)

-   :material-docker:{ .lg .middle } **One-Command Local Wazuh**

    ---

    Spin up a single-node Wazuh Docker stack locally for rule development and testing with `wazctl localenv docker start`.

    [:octicons-arrow-right-24: Local Docker Environment](getting-started/local-environment.md)

-   :material-console:{ .lg .middle } **Script-Friendly by Design**

    ---

    Switch between `json`, `yaml`, and `table` outputs (`-o`), use env-only configuration in CI, pipe secrets via `--password-stdin`, and get non-interactive safety defaults.

    [:octicons-arrow-right-24: Output & Queries](guides/output-and-queries.md) · [:octicons-arrow-right-24: CLI Reference](reference/cli-reference.md)

</div>

---

## Quick Peek

```bash
# 1. Generate a config file (mode 0600) and verify credentials
wazctl init config
wazctl test auth --info

# 2. Inspect fleet health and agents
wazctl agents summary -o table
wazctl agents list --status active -o table

# 3. Evaluate a log line against live decoders & rules
wazctl logtest run -o yaml -e \
  "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"

# 4. Scaffold, validate offline, and run a v2 rule test suite
wazctl init rule ssh_invalid_user
wazctl test validate ssh_invalid_user.yaml -o table
wazctl test rule ssh_invalid_user.yaml --deploy -o table --junit report.xml
```

---

## Where to Start

1. **[Install `wazctl`](getting-started/installation.md)** from signed GitHub Releases or `go install`.
2. Follow the **[Quickstart](getting-started/quickstart.md)** to connect to your Wazuh manager (or spin up a [Local Docker Environment](getting-started/local-environment.md)).
3. Review **[Configuration](getting-started/configuration.md)** for config file search order and `WAZCTL_*` environment variables.
4. Explore the **[Rule Testing Framework](rule-testing/overview.md)** to build automated CI pipelines for your Wazuh detections.
