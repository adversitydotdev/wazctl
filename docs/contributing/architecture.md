# Architecture

This page explains how `wazctl` is organized internally so contributors can navigate the repository quickly and add new commands or capabilities cleanly.

---

## High-Level Design

`wazctl` separates CLI wiring, business/API actions, configuration, schemas, and output formatting into distinct packages with explicit dependency injection — avoiding global mutable state so every command can be unit-tested cleanly in memory.

```mermaid
flowchart TD
    Main["main.go"] --> Cmd["cmd/ (Cobra CLI + App DI)"]
    Cmd --> Config["config/ & models/configurations/"]
    Cmd --> Printers["internal/printers/ (json/yaml/table)"]
    Cmd --> Templates["internal/templates/ (config & rule scaffolds)"]
    Cmd --> LocalEnv["internal/instance/local/docker/"]
    Cmd --> RuleTest["pkg/ruletest/ (Runner, Assert, JUnit)"]
    Cmd --> Actions["pkg/actions/ (WazctlClient & IndexerClient)"]
    RuleTest --> SchemaV2["models/schemas/rules/v2/"]
    RuleTest --> Actions
    Actions --> Wasabi["wasabi/v4 (Generated Wazuh OpenAPI SDK)"]
    Actions --> OpenSearch["pkg/opensearch/ (Indexer HTTP client)"]
```

---

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `main.go` | Entry point — calls `cmd.Execute()`. |
| `cmd/` | Cobra command tree, flag parsing, table builders, confirmation prompts, and `App` dependency container. |
| `config/` | Config discovery (`.wazctl.yaml`, `~/.wazctl.yaml`, `~/.config/wazctl.yaml`), `WAZCTL_*` env overrides, and defaults. |
| `models/configurations/` | Go structs for `WazuhCtlConfig` (`wazuh`, `indexer`, `local`). |
| `models/schemas/rules/v2/` | Embedded v2 JSON Schema (`schema.json`), strict YAML/JSON parser & validator (`schema.go`), and offline XML/CDB fixture parsers (`fixtures.go`). |
| `models/schemas/rules/v1/` | Legacy v1 schema retained for reference and migration detection. |
| `pkg/actions/` | Typed service layer wrapping `wasabi/v4` (`WazctlClient`), raw HTTP requests (`RawRequest`), JWT auth (`auth.go`), version compatibility checks (`compat.go`), error wrapping (`api_error.go`), and OpenSearch Indexer actions (`indexer_client.go`). |
| `pkg/opensearch/` | Minimal HTTP Basic Auth client for Wazuh Indexer security API calls. |
| `pkg/ruletest/` | v2 rule test execution engine: file discovery & runner (`runner.go`), `PUT /logtest` parser & dot-path field lookup (`logtest_parse.go`), assertion evaluator (`assert.go`), and JUnit XML serializer (`junit.go`). |
| `internal/printers/` | Unified `json`, `yaml` (JSON-normalized for wire names), and `table` (`text/tabwriter`) output renderer. |
| `internal/templates/` | Config file scaffold (`config/`) and v2 rule test scaffolds (`rules/`: `basic`, `correlation`, `json`, `windows`, plus `--from-file`/`--from-rule`). |
| `internal/instance/local/docker/` | `wazuh-docker` Git clone, cert generation, `docker compose` lifecycle, and dashboard readiness polling. |
| `integration/` | Build-tagged (`//go:build integration`) tests run against a live `wazuh/wazuh-manager` container in CI. |
| `demos/` & `scripts/` | Deterministic local mock Wazuh server (`demos/mockserver`) and VHS tapes (`demos/tapes`) used to regenerate README/docs GIFs without live credentials. |

---

## Key Architectural Patterns

### 1. Constructor-Based `App` Dependency Injection (`cmd/root.go`)

`NewRootCmd(app *App)` constructs a fresh Cobra command tree with zero package-level mutable state. `App` holds global flags plus injectable factories:

- `LoadConfig(path string)`
- `NewWazuhClient(ctx, cfg, opts)`
- `NewIndexerClient(cfg, opts)`
- `NewDockerManager(opts)`

Because commands read stdout/stderr/stdin via `cmd.OutOrStdout()`, `cmd.ErrOrStderr()`, and `cmd.InOrStdin()`, unit tests in `cmd/` can inject `httptest.Server`-backed clients and assert exact stdout, stderr, exit behavior, and confirmation prompts in parallel.

### 2. Hybrid `wasabi` + `RawRequest` Pattern (`pkg/actions/`)

- Standard JSON endpoints use the strongly typed `wasabi/v4` OpenAPI client (`ctl.Client.AgentsAPI`, `RulesAPI`, `SecurityAPI`, `LogtestAPI`, etc.).
- Endpoints that return raw XML/text (`raw=true`), accept `application/octet-stream` / `application/xml` uploads, or have inconsistent OpenAPI schemas use `ctl.RawRequest(...)` directly — sharing the exact same JWT, TLS config, timeout, and error-formatting path.

### 3. Narrow Interfaces for Rule Testing (`pkg/ruletest/`)

`ruletest.Runner` depends on two small interfaces — `LogtestClient` (`RunLogtest`, `EndLogtestSession`) and `FixtureClient` (`Put/Delete` for rules, decoders, and lists) — rather than a concrete client, keeping the rule test engine fast and completely unit-testable with fake implementations.

### 4. Consistent Error & Safety Conventions

- `apiError(...)` appends the Wazuh API HTTP response body (which contains Wazuh's detailed error title/detail) to every SDK error.
- `confirmAction(...)` prompts on `stderr` only for interactive TTYs and respects `-y/--yes`.
- `writeFileSafe(...)` uses `O_CREATE|O_EXCL` unless `--force` is passed, preventing accidental overwrites.
- `cmd.Execute()` hooks `os.Interrupt` and `syscall.SIGTERM` into `context.Context` for clean cancellation.
