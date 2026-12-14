# Schema v2 Reference

Rule test suites are authored in **YAML** (`.yaml` / `.yml`) or **JSON** (`.json`) conforming to the strict v2 schema (`additionalProperties: false` — unknown keys are rejected immediately during parsing).

Canonical JSON Schema URL:

```text
https://raw.githubusercontent.com/adversitydotdev/wazctl/master/models/schemas/rules/v2/schema.json
```

---

## Top-Level Structure

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schemaVersion` | integer | **Yes** | Must be `2`. |
| `name` | string | **Yes** | Human-readable suite name (non-empty). Used as the JUnit `<testsuite name="...">`. |
| `author` | string | No | Author or owning team. |
| `description` | string | No | Summary of what the suite verifies. |
| `rules` | `Fixture[]` | No | Custom Wazuh rule XML fixtures uploaded when `--deploy` is enabled. |
| `decoders` | `Fixture[]` | No | Custom Wazuh decoder XML fixtures uploaded when `--deploy` is enabled. |
| `lists` | `Fixture[]` | No | Custom Wazuh CDB list fixtures uploaded when `--deploy` is enabled. |
| `defaults` | `EventDefaults` | No | Default `logFormat` and `location` applied to every case unless overridden. |
| `cases` | `TestCase[]` | **Yes** | One or more test cases (must have unique `name`s within the suite). |

---

## Fixtures (`rules`, `decoders`, `lists`)

Each fixture entry represents one file deployed to the Wazuh manager when running with `--deploy`:

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | No | Optional remote filename on the manager (must be a plain filename without `/` or `\`). Defaults to the basename of `file`, or a unique `wazctl_test_*` name for inline fixtures. |
| `file` | string | Exactly one of `file` or `content` | Path to a local XML or CDB list file, resolved relative to the test YAML file's directory (or absolute). |
| `content` | string | Exactly one of `file` or `content` | Inline XML or CDB list text. |

### Offline Fixture Validation Rules

Running `wazctl test validate` (or `wazctl test rule --deploy`) verifies every fixture offline:

- **`rules` XML:** Must be valid XML with at least one `<rule>` wrapped inside a `<group name="...">` element. Every `<rule>` must have an integer `id` and an integer `level` between `0` and `16`. Multiple top-level `<group>` elements are supported.
- **`decoders` XML:** Must be valid XML with at least one `<decoder name="...">` element with a non-empty `name` attribute. Multiple top-level `<decoder>` elements are supported.
- **`lists` CDB:** Must contain at least one `key:value` line (blank lines and `#` comments are ignored; every non-comment line must contain `:` with a non-empty key before it).

Example combining file-based and inline fixtures:

```yaml
lists:
  - name: threat_ips
    content: |
      # Known bad test IPs
      203.0.113.99:scanner
decoders:
  - file: ../decoders/custom_gateway.xml
rules:
  - file: ../rules/100200-gateway.xml
```

---

## Defaults (`defaults`)

| Field | Type | Default (if omitted) | Description |
| --- | --- | --- | --- |
| `logFormat` | string | `syslog` | Default Wazuh `log_format` sent to `PUT /logtest`. |
| `location` | string | `wazctl` | Default source location reported to `wazuh-logtest`. |

### Allowed `logFormat` Values

`wazctl` validates `logFormat` against the exact set accepted by Wazuh's `PUT /logtest` API:

- `syslog`
- `json`
- `snort-full`
- `squid`
- `eventlog`
- `eventchannel`
- `audit`
- `mysql_log`
- `postgresql_log`
- `nmapg`
- `iis`
- `command`
- `full_command`
- `djb-multilog`
- `multi-line`

---

## Test Cases (`cases[]`)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `name` | string | **Yes** | — | Unique name within the suite (used for `--filter` regex matching and JUnit `<testcase name="...">`). |
| `description` | string | No | `""` | Human-readable description of the scenario. |
| `skip` | boolean | No | `false` | When `true`, the case is marked `skipped` without calling `logtest`. |
| `stateful` | boolean | No | `false` | When `true`, reuses the `wazuh-logtest` session token across all events in the case (required for correlation/frequency rules). When `false`, each event runs in a fresh session that is closed immediately afterward. |
| `logFormat` | string | No | inherits `defaults.logFormat` | Case-level override for `log_format`. |
| `location` | string | No | inherits `defaults.location` | Case-level override for `location`. |
| `events` | `EventInput[]` | **Yes** | — | One or more log events to feed to `wazuh-logtest` in order. Assertions run against the **final** event's response. |
| `expect` | `Expectations` | **Yes** | — | One or more structured assertions evaluated against the final `logtest` output. |

### Event Inputs (`events[]`)

Each item in `events` can be either a **plain string** or an **object**:

=== "Plain string"

    ```yaml
    events:
      - 'Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2'
    ```

=== "Object with `repeat` and overrides"

    ```yaml
    stateful: true
    events:
      - event: 'Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.42 port 51234 ssh2'
        repeat: 5
        logFormat: syslog
        location: /var/log/auth.log
    ```

| Event Object Field | Type | Required | Description |
| --- | --- | --- | --- |
| `event` | string | **Yes** | Raw log line / JSON payload string. |
| `repeat` | integer (`>= 1`) | No (default `1`) | Number of times to send this event sequentially. |
| `logFormat` | string | No | Per-event override for `logFormat`. |
| `location` | string | No | Per-event override for `location`. |

---

## Assertions (`expect`)

At least one top-level assertion field (`alert`, `decoder`, `rule`, `data`, or `dataRegex`) must be declared. **All** declared assertions are evaluated (the runner reports every mismatch in a single pass rather than stopping at the first failure).

### `expect.alert`

| Field | Type | Description |
| --- | --- | --- |
| `alert` | boolean | Asserts `data.alert` returned by `wazuh-logtest` (`true` or `false`). |

### `expect.decoder`

At least one of `name` or `parent` must be set.

| Field | Type | Description |
| --- | --- | --- |
| `decoder.name` | string | Exact match against `output.decoder.name`. |
| `decoder.parent` | string | Exact match against `output.decoder.parent`. |

### `expect.rule`

At least one rule assertion must be set.

| Field | Type | Constraints | Description |
| --- | --- | --- | --- |
| `rule.id` | string | Cannot equal `notId` | Exact match against `output.rule.id`. |
| `rule.notId` | string | Cannot equal `id` | Asserts that this rule ID did **not** fire. Works even when *no* rule fired at all (ideal for negative/benign test cases). |
| `rule.level` | integer | `0`–`16` | Exact match against `output.rule.level`. |
| `rule.minLevel` | integer | `0`–`16`, `<= maxLevel` | Asserts `output.rule.level >= minLevel`. |
| `rule.maxLevel` | integer | `0`–`16`, `>= minLevel` | Asserts `output.rule.level <= maxLevel`. |
| `rule.groupsContains` | `string[]` | non-empty | Every listed group must appear in `output.rule.groups`. |
| `rule.mitreContains` | `string[]` | non-empty | Every listed MITRE ATT&CK ID (e.g. `T1110`) must appear in `output.rule.mitre.id`. |
| `rule.descriptionContains` | string | non-empty | Substring match against `output.rule.description`. |
| `rule.descriptionRegex` | string | valid Go RE2 regex | Regex match against `output.rule.description`. |
| `rule.firedTimes` | integer | `>= 1` | Exact match against `output.rule.firedtimes`. |
| `rule.minFiredTimes` | integer | `>= 1` | Asserts `output.rule.firedtimes >= minFiredTimes`. |

!!! note "Negative tests with `rule.notId` only"
    If `expect.rule` specifies **only** `notId` (and no positive rule assertions like `id` or `level`), the test passes both when a different rule fires *and* when no rule fires at all. If any positive rule assertion is present and no rule fired, the test fails with `expected a rule match, but no rule fired`.

### `expect.data` & `expect.dataRegex`

Assert on extracted fields inside `output.data`:

- **`data`**: map of `fieldPath: "exact expected value"`
- **`dataRegex`**: map of `fieldPath: "Go RE2 regular expression"`

#### Dot-Path & Value Stringification Semantics

`LookupDataField` resolves keys in two steps:

1. Checks for an exact top-level key in `output.data` first (handles flat dotted keys if Wazuh emits them directly).
2. Splits the path on `.` and traverses nested JSON maps (e.g. `win.system.eventID` → `output.data["win"]["system"]["eventID"]`).

Non-string JSON values are normalized to strings before comparison (booleans as `"true"`/`"false"`, exact integers without decimals such as `"4625"`, complex values as compact JSON).

Example:

```yaml
expect:
  alert: true
  decoder:
    name: json
  rule:
    id: "100300"
    minLevel: 8
    mitreContains:
      - T1110
  data:
    win.system.eventID: "4625"
    win.eventdata.targetUserName: Administrator
  dataRegex:
    win.eventdata.ipAddress: '^192\.0\.2\.\d+$'
```

---

## Migrating from Legacy v1 Format

Older `wazctl` prototypes generated a v1 format using `ruleId`, `ruleName`, `ruleContent`, and shell-command `edges` (without `schemaVersion`).

If you pass a v1 file to `wazctl test validate` or `wazctl test rule`, `wazctl` detects it and prints a migration error. To migrate a v1 file to v2:

| Legacy v1 Field | v2 Equivalent |
| --- | --- |
| *(none)* | `schemaVersion: 2` |
| `ruleName` | `name` |
| `ruleAuthor` | `author` |
| `description` | `description` |
| `ruleContent` | `rules: [{ name: <file>.xml, content: ... }]` (or `file: <path>`) |
| `edges[].command` | `cases[].events` (raw log lines fed directly to `wazuh-logtest`) |
| `edges[].expectedOutcome` | `cases[].expect` (structured `alert`, `decoder`, `rule`, `data`, `dataRegex` assertions) |
