# Running Rule Tests & CI/CD Integration

This guide covers offline validation, live execution against `wazuh-logtest`, fixture lifecycle management, filtering, JUnit XML reporting, and ready-to-use CI pipeline configurations.

---

## Offline Validation (`wazctl test validate`)

Validate one or more test files or entire directories **without connecting to a Wazuh manager**:

```bash
wazctl test validate ssh_invalid_user.yaml
wazctl test validate ./tests/ -o table
wazctl test validate ./tests/sshd.yaml ./tests/windows/ -o json
```

What `test validate` checks:

1. Strict YAML/JSON parsing (`schemaVersion: 2`, no unknown fields, valid regexes, valid `logFormat`, unique case names, non-empty assertions).
2. Resolution of all `file:` fixture paths relative to each YAML file.
3. Offline XML validation for `rules` (`<group>` + `<rule id="..." level="0..16">`) and `decoders` (`<decoder name="...">`).
4. Offline `key:value` validation for CDB `lists`.

`wazctl test rule <paths...> --validate-only` runs the exact same offline check.

---

## Executing Suites (`wazctl test rule`)

Alias: `wazctl test rules`

```bash
# Run a single suite against already-loaded manager rules
wazctl test rule ./tests/sshd_5710.yaml -o table

# Run an entire directory, deploying declared fixtures temporarily
wazctl test rule ./tests/ --deploy -o table

# Filter test cases by regex and stop on first failure
wazctl test rule ./tests/ --deploy --filter 'bruteforce|invalid_user' --fail-fast -o table

# Export JUnit XML for CI test summaries
wazctl test rule ./tests/ --deploy --junit report.xml -o table
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--deploy` | `false` | Upload each suite's declared `lists`, `decoders`, and `rules` fixtures before running its cases and delete them automatically afterward. |
| `--validate-only` | `false` | Run offline schema and fixture validation without contacting Wazuh. |
| `--filter <regex>` | `""` | Only run test cases whose `name` matches this Go RE2 regex (non-matching cases are reported as `SKIPPED`). |
| `--fail-fast` | `false` | Stop immediately after the first failing or errored test case. |
| `--junit <path>` | `""` | Write a standard JUnit XML report (`<testsuites>`) to this file path (parent directories are created automatically). |

### Directory Discovery Rules

When you pass a directory to `test validate` or `test rule`:

- Directories are walked recursively and results are sorted and deduplicated.
- Files ending in `.yaml` or `.yml` are discovered.
- Hidden files (such as `.wazctl.yaml`) and hidden subdirectories (such as `.git/`) are skipped automatically.
- Explicit `.json` files can also be passed directly by path.

---

## How `--deploy` Works

When `--deploy` is set on a suite with fixtures:

1. **Pre-flight validation:** All fixture files are read and validated offline before any API upload occurs.
2. **Dependency-ordered upload:** Fixtures are uploaded with `overwrite=true` in strict dependency order:
   1. `lists` (CDB lookup lists)
   2. `decoders`
   3. `rules`
3. **Execution:** Every non-skipped case in the suite runs against `PUT /logtest`.
   - Stateless cases (`stateful: false`) close their `logtest` session immediately after each event so the manager's session pool is never exhausted.
   - Stateful cases (`stateful: true`) reuse one session token across all events in the case and close it via `DELETE /logtest/sessions/{token}` on completion.
4. **Guaranteed reverse-order cleanup:** A deferred cleanup runs (with a 30-second context independent of cancellation) deleting uploaded fixtures in reverse order:
   1. `rules`
   2. `decoders`
   3. `lists`

!!! warning "Avoid colliding with production rule filenames"
    When using `--deploy` against a shared or staging manager, give inline fixtures distinct names (or omit `name` so `wazctl` generates a unique timestamped `wazctl_test_*` filename). Because `--deploy` uploads with `overwrite=true` and deletes the uploaded filename on cleanup, do **not** point a test fixture's `name` at an existing production file such as `local_rules.xml` on a live production manager. Prefer a dedicated CI/ephemeral `wazuh/wazuh-manager` container.

---

## Understanding Exit Codes & Reports

- **Exit `0`**: All executed test cases passed (skipped cases do not cause failure).
- **Exit `1`**: At least one case failed an assertion (`FAILED`) or hit an API/logtest engine error (`ERROR`).

In `-o table` mode, each case displays `SUITE`, `CASE`, `STATUS`, `RULE`, `LEVEL`, `DECODER`, and `DETAIL` (duration in `ms` on pass, or semicolon-joined assertion failure messages on failure).

In `-o json` or `-o yaml` mode, the full structured report (`suites`, `passed`, `failed`, `skipped`, `errors`, `durationMs`, per-case `actual`, `failures`, `error`) is emitted to `stdout`.

---

## CI/CD Recipes

### GitHub Actions: Ephemeral `wazuh-manager` + JUnit Report

This workflow validates all rule tests offline first, then boots a real `wazuh/wazuh-manager` container matching your target Wazuh version, runs `wazctl test rule --deploy --junit`, and publishes test results on the PR:

```yaml
name: Wazuh Rule Tests

on:
  pull_request:
    paths:
      - "rules/**"
      - "decoders/**"
      - "lists/**"
      - "tests/**"
  push:
    branches: [main]

jobs:
  validate:
    name: Offline Validation
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"

      - name: Install wazctl
        run: go install github.com/adversitydotdev/wazctl@latest

      - name: Validate rule test suites offline
        run: wazctl test validate ./tests/ -o table

  rule-tests:
    name: Execute Logtest Suites
    needs: validate
    runs-on: ubuntu-latest
    env:
      WAZUH_VERSION: "4.12.0"
      WAZCTL_ENDPOINT: "localhost"
      WAZCTL_PORT: "55000"
      WAZCTL_PROTOCOL: "https"
      WAZCTL_USERNAME: "wazuh-wui"
      WAZCTL_PASSWORD: "MyS3cr37P450r.*-"
      WAZCTL_SKIP_TLS_VERIFY: "true"
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"

      - name: Install wazctl
        run: go install github.com/adversitydotdev/wazctl@latest

      - name: Start ephemeral wazuh-manager
        run: |
          docker run -d --name wazuh -p 55000:55000 \
            -e API_USERNAME="$WAZCTL_USERNAME" \
            -e API_PASSWORD="$WAZCTL_PASSWORD" \
            -e INDEXER_URL=https://localhost:9200 \
            -e INDEXER_USERNAME=admin \
            -e INDEXER_PASSWORD=admin \
            -e FILEBEAT_SSL_VERIFICATION_MODE=none \
            "wazuh/wazuh-manager:${WAZUH_VERSION}"
          for i in $(seq 1 60); do
            [ "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:55000/ || true)" = "401" ] && exit 0
            sleep 5
          done
          echo "::error::Wazuh API not ready after 300s"
          exit 1

      - name: Run rule test suites
        run: wazctl test rule ./tests/ --deploy --junit junit-rules.xml -o table

      - name: Publish JUnit test report
        if: always()
        uses: mikepenz/action-junit-report@v5
        with:
          report_paths: junit-rules.xml
          check_name: Wazuh Rule Tests
```

### GitLab CI: Against a Dedicated Staging Manager

```yaml
stages:
  - validate
  - test

validate-rules:
  stage: validate
  image: golang:1.24
  before_script:
    - go install github.com/adversitydotdev/wazctl@latest
  script:
    - wazctl test validate ./tests/ -o table

run-rule-tests:
  stage: test
  image: golang:1.24
  variables:
    WAZCTL_ENDPOINT: "$STAGING_WAZUH_HOST"
    WAZCTL_USERNAME: "$STAGING_WAZUH_USER"
    WAZCTL_PASSWORD: "$STAGING_WAZUH_PASSWORD"
  before_script:
    - go install github.com/adversitydotdev/wazctl@latest
  script:
    - wazctl test rule ./tests/ --deploy --junit junit-rules.xml -o table
  artifacts:
    when: always
    reports:
      junit: junit-rules.xml
```

### Pre-Commit Hook (Fast Offline Check)

Catch schema typos and broken rule XML before pushing:

```bash
#!/usr/bin/env bash
set -euo pipefail
wazctl test validate ./tests/ -o table
```
