# Rule Testing Framework (v2)

`wazctl` includes a **logtest-first, deterministic rule testing framework** for Wazuh detection engineering. Instead of manually copying log lines into `wazuh-logtest` or running fragile shell commands against live endpoints, you declare your rules, decoders, CDB lists, test events, and structured assertions in versioned YAML (or JSON) files — and run them locally or in CI.

![wazctl v2 rule test scaffolding, offline validation, logtest execution, and JUnit XML export demo](../assets/demo-rule-testing.gif)

---

## Why Logtest-First (v2)?

Detection-as-code requires tests that are:

- **Fast & deterministic:** Evaluate events directly through Wazuh's `PUT /logtest` engine in milliseconds without needing an agent, indexer, or simulated attacks.
- **Self-contained:** Bundle inline or file-referenced rule XML, decoder XML, and CDB lists right alongside your test cases, and temporarily deploy/clean them up automatically with `--deploy`.
- **Machine-assertable:** Assert alert state, decoder name/parent, rule ID (positive `id` and negative `notId`), level bounds, groups, MITRE ATT&CK IDs, descriptions, `firedtimes`, and exact/regex matches on decoded fields (including dot paths like `win.system.eventID`).
- **Stateful when needed:** Test multi-event frequency and correlation rules (`frequency`, `timeframe`, `if_matched_sid`) by setting `stateful: true` and `repeat: N`.
- **CI-native:** Validate offline in pre-commit hooks (`wazctl test validate`), run directories of suites in CI (`wazctl test rule ./tests/ --deploy`), and export standard JUnit XML (`--junit report.xml`).

---

## End-to-End Workflow

```mermaid
flowchart LR
    A["1. Scaffold<br/>wazctl init rule"] --> B["2. Offline Validate<br/>wazctl test validate"]
    B --> C["3. Execute<br/>wazctl test rule --deploy"]
    C --> D["4. CI Report<br/>--junit report.xml"]
```

1. **Scaffold** a test suite from a starter template, an existing local XML file, or a live rule on your manager:
   ```bash
   wazctl init rule ssh_invalid_user
   ```
2. **Validate offline** (strict YAML/JSON schema check + XML/CDB fixture syntax checks — no manager connection required):
   ```bash
   wazctl test validate ssh_invalid_user.yaml -o table
   ```
3. **Run against `wazuh-logtest`** (with `--deploy` to temporarily upload declared fixtures and automatically delete them when the suite finishes):
   ```bash
   wazctl test rule ssh_invalid_user.yaml --deploy -o table
   ```
4. **Integrate in CI** with directory discovery and JUnit XML export:
   ```bash
   wazctl test rule ./tests/ --deploy --junit report.xml -o table
   ```

---

## Next Steps

- **[Scaffolding & Templates](scaffolding.md):** Explore all four starter templates (`basic`, `correlation`, `json`, `windows`), `--from-file`, `--from-rule`, and IDE autocomplete via JSON Schema.
- **[Schema v2 Reference](schema-v2.md):** Complete reference for every YAML/JSON field, assertion operator, fixture rule, and migrating from legacy v1 files.
- **[Running & CI/CD Integration](running-and-ci.md):** Execution semantics, fixture deployment order, filtering, fail-fast, JUnit XML, and GitHub Actions / GitLab CI templates.
