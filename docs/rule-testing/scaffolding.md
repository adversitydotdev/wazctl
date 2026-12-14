# Scaffolding & Starter Templates

`wazctl init rule` generates valid, ready-to-run v2 rule test suites with an inline `# yaml-language-server: $schema=...` header for editor validation and autocomplete.

---

## Basic Usage

```bash
# Positional name (creates ssh_invalid_user.yaml in the current directory)
wazctl init rule ssh_invalid_user

# Equivalent using -n/--name and a target directory
wazctl init rule -n ssh_invalid_user --dir tests/

# Preview to stdout without writing a file
wazctl init rule ssh_invalid_user --stdout

# Overwrite an existing test file
wazctl init rule ssh_invalid_user --force
```

If you omit the `.yaml` or `.yml` extension on the name, `wazctl` appends `.yaml` automatically without duplicating it. Passing both a positional `<name>` and `-n/--name` is rejected as ambiguous.

---

## Starter Templates (`-t, --template`)

`wazctl` ships with four built-in templates:

| Template | Default Suite Name | Default Rule ID | What It Demonstrates |
| --- | --- | --- | --- |
| `basic` *(default)* | `ssh_invalid_user` | `100100` | Custom SSH invalid-user rule (`<if_sid>5710</if_sid>`) with positive + negative (`notId`) cases and `srcip` data assertion. |
| `correlation` | `ssh_bruteforce_correlation` | `100100` & `100101` | Base rule + frequency/timeframe correlation rule with MITRE `T1110`, `stateful: true`, and `repeat: 5`. |
| `json` | `custom_json_blocked_action` | `100200` | Custom JSON-decoded log rule (`<decoded_as>json</decoded_as>`, `<field>` matches) with positive + negative cases. |
| `windows` | `windows_failed_logon` | `100300` | Windows Eventchannel JSON rule (Event ID `4625`) using dot-path data assertions (`win.system.eventID`, `win.eventdata.targetUserName`, `win.eventdata.ipAddress`). |

### Customize Generated Metadata

```bash
wazctl init rule brute_force \
  --template correlation \
  --dir tests/sshd/ \
  --rule-id 100500 \
  --author "Detection Engineering"
```

- `--rule-id <int>`: sets the custom rule ID (must be an integer; Wazuh reserves `100000`–`120000` for custom rules). For `correlation`, the correlation rule gets `rule-id + 1`.
- `--author <str>`: populates the top-level `author` field.

---

## Smart Scaffolding from Existing Rules

Instead of starting from a generic template, you can scaffold directly from an existing local XML file or a rule already loaded on your Wazuh manager. (`--from-file` and `--from-rule` are mutually exclusive.)

### From a Local Rule XML File (`--from-file`)

`wazctl` parses every `<rule>` inside your XML file, extracts its `id`, `level`, `description`, and inherited `<group>` names, wires the `rules` fixture using a **relative file path**, and generates a positive + negative test case pair for every rule in the file:

```bash
wazctl init rule custom_ssh_test \
  --from-file ./rules/100100-custom-ssh.xml \
  --dir ./tests/
```

In the generated `./tests/custom_ssh_test.yaml`, the fixture automatically resolves to `file: ../rules/100100-custom-ssh.xml`. Replace the `REPLACE_WITH_MATCHING_LOG_EVENT` and `REPLACE_WITH_BENIGN_LOG_EVENT` placeholders with real sample logs and run `wazctl test rule ./tests/custom_ssh_test.yaml --deploy`.

### From a Live Manager Rule (`--from-rule`)

Query a rule ID directly from your configured Wazuh manager (useful for writing regression tests against stock or already-deployed rules without duplicating XML fixtures):

```bash
wazctl init rule sshd_5710_test --from-rule 5710 --dir ./tests/
```

Because the rule already exists on the manager, no `rules:` fixture block is emitted — you can run the suite immediately without `--deploy`.

---

## IDE Autocomplete & Embedded JSON Schema (`--schema`)

Every scaffolded YAML file begins with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/adversitydotdev/wazctl/master/models/schemas/rules/v2/schema.json
```

This header automatically enables inline validation, hover docs, and autocomplete in:

- **VS Code** (with the Red Hat YAML extension)
- **JetBrains IDEs** (GoLand, IntelliJ, PyCharm — built-in YAML schema support)
- **Neovim / Helix / Zed** (via `yaml-language-server`)

### Offline / Air-Gapped Schema Export

To print the exact JSON Schema embedded inside your `wazctl` binary (no internet required):

```bash
wazctl init rule --schema > ./wazctl-rule-v2.schema.json
```

You can then point `# yaml-language-server: $schema=./wazctl-rule-v2.schema.json` at the local file.

---

## Complete Flag Summary for `wazctl init rule`

| Flag | Default | Description |
| --- | --- | --- |
| `-n, --name <name>` | *(positional arg)* | Name or path of the new rule test file. |
| `-d, --dir <dir>` | `""` | Destination directory (created automatically if missing). |
| `-t, --template <name>` | `basic` | Starter template: `basic`, `correlation`, `json`, or `windows`. |
| `--author <str>` | `""` | Author metadata for the suite. |
| `--rule-id <int>` | template default | Custom Wazuh rule ID for the scaffolded inline rule. |
| `--from-file <path>` | `""` | Scaffold tests from a local Wazuh rule XML file (mutually exclusive with `--from-rule`). |
| `--from-rule <id>` | `0` | Scaffold tests from a live rule ID on the configured manager (mutually exclusive with `--from-file`). |
| `--stdout` | `false` | Print generated YAML to `stdout` instead of writing a file. |
| `--schema` | `false` | Print the embedded v2 JSON Schema to `stdout` and exit. |
| `--force` | `false` | Overwrite an existing file. |
