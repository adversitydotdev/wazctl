# Development & Releases

Thank you for contributing to `wazctl`! This guide covers local development setup, running unit and integration tests, linting, building docs, regenerating terminal demos, and how releases work.

---

## Prerequisites

- **Go** matching `go.mod` (currently **Go 1.24+**)
- **Git**
- Optional:
  - [`golangci-lint`](https://golangci-lint.run/) v2.1+ (matches CI)
  - **Docker** (for running live integration tests)
  - **Python 3** + `mkdocs-material` (for previewing documentation locally)
  - [`vhs`](https://github.com/charmbracelet/vhs) (for regenerating demo GIFs)

---

## Local Setup & Common Commands

```bash
git clone https://github.com/adversitydotdev/wazctl.git
cd wazctl

# Build the binary
go build .
./wazctl --version

# Run all unit tests with race detector
go test -race ./...

# Format and vet
gofmt -w .
go vet ./...
go vet -tags integration ./integration/

# Lint (same config as CI: .golangci.yml)
golangci-lint run
```

---

## Running Live Integration Tests

The `integration/` package is guarded by `//go:build integration` and tests `wazctl` end-to-end against a real `wazuh/wazuh-manager` container matching the exact `wasabi` version in `go.mod`.

```bash
# 1. Determine the pinned wasabi / Wazuh version
WAZUH_VER=$(go list -m -f '{{.Version}}' github.com/adversitydotdev/wasabi/v4)
WAZUH_VER=${WAZUH_VER#v}

# 2. Boot a matching wazuh-manager container
docker run -d --name wazuh -p 55000:55000 \
  -e API_USERNAME="wazuh-wui" \
  -e API_PASSWORD="MyS3cr37P450r.*-" \
  -e INDEXER_URL=https://localhost:9200 \
  -e INDEXER_USERNAME=admin \
  -e INDEXER_PASSWORD=admin \
  -e FILEBEAT_SSL_VERIFICATION_MODE=none \
  "wazuh/wazuh-manager:${WAZUH_VER}"

# 3. Wait until port 55000 responds with 401 (API up)
until [ "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:55000/)" = "401" ]; do
  sleep 5
done

# 4. Run the integration test suite
WAZUH_HOST=localhost WAZUH_PORT=55000 \
WAZUH_USER=wazuh-wui WAZUH_PASSWORD="MyS3cr37P450r.*-" \
  go test -count=1 -tags integration -v ./integration/

# 5. Clean up
docker rm -f wazuh
```

---

## Previewing & Building Documentation

The documentation site uses **MkDocs Material** (`mkdocs.yml` + `docs/`).

=== "Using `pip` / venv"

    ```bash
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r docs/requirements.txt

    # Live-reloading local server at http://127.0.0.1:8000
    mkdocs serve

    # Strict production build (fails on broken links or nav warnings)
    mkdocs build --strict
    ```

=== "Using `uv`"

    ```bash
    uvx --with mkdocs-material mkdocs serve
    uvx --with mkdocs-material mkdocs build --strict
    ```

Pushes to `master` that modify `docs/**` or `mkdocs.yml` automatically build and deploy the site to GitHub Pages via `.github/workflows/docs.yaml`.

---

## Regenerating Terminal Demo GIFs

All demo GIFs in `assets/` (mirrored in `docs/assets/`) are recorded from deterministic [VHS](https://github.com/charmbracelet/vhs) tapes under `demos/tapes/` against the local mock server (`demos/mockserver`) using the real `wazctl` binary — no live Wazuh instance or credentials are needed:

```bash
./scripts/generate-demos.sh           # regenerate all GIFs into assets/
./scripts/generate-demos.sh overview  # regenerate a single tape
cp assets/demo-*.gif docs/assets/     # sync updated GIFs into docs/
```

---

## Pull Request & Commit Guidelines

`wazctl` uses [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) to drive automated versioning and changelog generation:

| Prefix | Effect on Release | Example |
| --- | --- | --- |
| `fix:` | Patch release (`0.7.0` → `0.7.1`) | `fix(agents): default older_than=0s for explicit IDs` |
| `feat:` | Minor release (`0.7.0` → `0.8.0`) | `feat(rules): add --from-rule scaffolding` |
| `feat!:` / `BREAKING CHANGE:` | Major / breaking change | `feat(rules)!: v2 rule test schema and runner` |
| `docs:`, `chore:`, `test:`, `refactor:` | No release unless bundled | `docs: add MkDocs Material documentation site` |

Before opening a PR against `master`, ensure:

1. `gofmt -l .` produces no output.
2. `go mod tidy` leaves `go.mod` / `go.sum` clean.
3. `go vet ./...` and `golangci-lint run` pass.
4. `go test -race ./...` passes with tests covering new behavior.
5. Documentation (`docs/`, `README.md`) is updated if CLI commands, flags, or schemas changed.

---

## CI & Automated Releases

- **CI (`.github/workflows/ci.yaml`)** runs on every PR and push to `master`:
  - `test`: `gofmt`, `go mod tidy`, `go vet`, `golangci-lint`, `go test -race ./...`
  - `integration`: boots `wazuh/wazuh-manager` matching `wasabi` and runs `go test -tags integration ./integration/`
  - `snapshot`: validates GoReleaser packaging (`goreleaser build --snapshot --clean`)
- **Releases (`.github/workflows/release.yaml`)** run on pushes to `master`:
  - `release-please` opens/updates a Release PR and creates the GitHub Release + changelog when merged.
  - `goreleaser` cross-compiles static binaries (`linux`/`darwin`, `amd64`/`arm64`), generates `checksums.txt`, signs `checksums.txt` with `cosign` (Sigstore bundle), and attaches all artifacts plus `cosign.pub` to the release.
