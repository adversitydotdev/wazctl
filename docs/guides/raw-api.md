# Direct API Requests

The Wazuh Manager REST API exposes hundreds of endpoints (MITRE ATT&CK, Syscollector, SCA, Syscheck/FIM, Active Response, Rootcheck, CIS-CAT, Experimental, and more). Whenever you need an endpoint that does not yet have a dedicated first-class subcommand, use **`wazctl api request`**.

`wazctl api request` automatically handles:

- Config discovery and `WAZCTL_*` overrides
- JWT authentication (`Authorization: Bearer <token>`)
- TLS settings (`skipTlsVerify`), timeouts (`--timeout`), and compatibility checks
- Formatted JSON/YAML output (`-o json|yaml`) or verbatim output (`--raw`)

---

## Usage

```bash
wazctl api request <METHOD> <path> [flags]
```

`<path>` may start with or without a leading `/` (a leading `/` is added automatically if omitted).

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-q, --query <key=value>` | *(none)* | Query string parameter in `key=value` form (repeatable). |
| `-d, --data <body>` | `""` | Inline request body string (mutually exclusive with `-f`). |
| `-f, --file <path\|->` | `""` | Read request body from a local file, or `-` for `stdin` (mutually exclusive with `-d`). |
| `--content-type <mime>` | `application/json` *(when body is set)* | Request `Content-Type` header. |
| `--raw` | `false` | Write the raw HTTP response body verbatim without JSON/YAML formatting. |

---

## Practical Examples

### Query MITRE ATT&CK Techniques

```bash
wazctl api request GET /mitre/techniques -q limit=5 -q search=Brute -o yaml
```

### Inspect Syscollector Hardware & Packages for an Agent

```bash
wazctl api request GET /syscollector/001/hardware -o yaml
wazctl api request GET /syscollector/001/packages -q limit=20 -q search=openssl
```

### Check SCA (Security Configuration Assessment) Policies

```bash
wazctl api request GET /sca/001 -o yaml
wazctl api request GET /sca/001/checks/cis_ubuntu22-04 -q result=failed -q limit=10
```

### Trigger a Syscheck (FIM) Scan or Active Response

```bash
# Run FIM scan on agent 001
wazctl api request PUT /syscheck -q agents_list=001

# Run an active response command on agent 001
wazctl api request PUT /active-response \
  -q agents_list=001 \
  -d '{"command":"!restart-wazuh"}'
```

### Ingest Test Events (`POST /events`)

```bash
wazctl api request POST /events \
  -d '{"events":["Dec 13 10:00:00 host app[1]: synthetic test event"]}'
```

### Fetch Raw XML or Non-JSON Responses

```bash
wazctl api request GET /rules/files/local_rules.xml -q raw=true --raw
```

### Upload Binary / Octet-Stream Payloads from Stdin

```bash
cat custom.xml | wazctl api request PUT /rules/files/custom.xml \
  -q overwrite=true \
  -f - \
  --content-type application/octet-stream
```

---

## Note on `wazctl api agents`

For backwards compatibility with early `wazctl` versions, the entire `agents` subtree is also mounted under `wazctl api agents` (for example, `wazctl api agents list` is identical to `wazctl agents list`).
