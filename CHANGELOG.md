# Changelog

## [0.12.0](https://github.com/adversitydotdev/wazctl/compare/v0.11.0...v0.12.0) (2026-12-17)


### Features

* **localenv:** support Wazuh 5.0 Docker bootstrap ([#17](https://github.com/adversitydotdev/wazctl/issues/17)) ([ee1acce](https://github.com/adversitydotdev/wazctl/commit/ee1acce1d1c9b0c4a0f009aea90684a31dabd1c5))

## [0.11.0](https://github.com/adversitydotdev/wazctl/compare/v0.10.0...v0.11.0) (2026-12-17)


### Features

* add dual-major Wazuh 4.x and 5.0 support ([#15](https://github.com/adversitydotdev/wazctl/issues/15)) ([1ab3657](https://github.com/adversitydotdev/wazctl/commit/1ab36574699fc2ab3bd54cb1a24877c9b16582e3))

## [0.10.0](https://github.com/adversitydotdev/wazctl/compare/v0.9.0...v0.10.0) (2026-12-14)


### Features

* upgrade to wasabi v4.14.1 and support Wazuh 4.12.0-4.14.1 range ([#13](https://github.com/adversitydotdev/wazctl/issues/13)) ([4af7db8](https://github.com/adversitydotdev/wazctl/commit/4af7db8be03fe320b6cf9ed6198f7337ce4dadf4))

## [0.9.0](https://github.com/adversitydotdev/wazctl/compare/v0.8.0...v0.9.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* **cli:** default output format to table instead of json ([#12](https://github.com/adversitydotdev/wazctl/issues/12))

### Features

* **agents:** support deploy one-liner and API enrollment methods ([#10](https://github.com/adversitydotdev/wazctl/issues/10)) ([5b52868](https://github.com/adversitydotdev/wazctl/commit/5b52868afebb68b86069e56f64e25b6b7687d942))
* **cli:** default output format to table instead of json ([#12](https://github.com/adversitydotdev/wazctl/issues/12)) ([a0ed991](https://github.com/adversitydotdev/wazctl/commit/a0ed991c37ddf6307773ee26664dec9e069833e3))

## [0.8.0](https://github.com/adversitydotdev/wazctl/compare/v0.7.0...v0.8.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* **rules:** 'wazctl init rule' now scaffolds v2 rule test YAML files (schemaVersion: 2, logtest-based cases with structured expectations) instead of the v1 edges/command format. The v1 schema package remains available for backwards compatibility.

### Features

* **rules:** v2 rule test schema, smart scaffolding, and logtest execution engine ([#6](https://github.com/adversitydotdev/wazctl/issues/6)) ([4664aad](https://github.com/adversitydotdev/wazctl/commit/4664aadf31847113366e534c9fcfb81fe5df122b))

## [0.7.0](https://github.com/adversitydotdev/wazctl/compare/v0.6.0...v0.7.0) (2026-12-14)


### Features

* overhaul CLI ergonomics and expand Wazuh API coverage ([3456d02](https://github.com/adversitydotdev/wazctl/commit/3456d028c9e931ceef0bb70f15568928538efc3f))
* overhaul CLI ergonomics and expand Wazuh API coverage ([3f39244](https://github.com/adversitydotdev/wazctl/commit/3f39244dc0b4e6ec2f9ea233c5969bf8478e3284))

## [0.6.0](https://github.com/adversitydotdev/wazctl/compare/v0.5.0...v0.6.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* module is now github.com/adversitydotdev/wazctl (`go install github.com/adversitydotdev/wazctl@latest`).

### Features

* adversitydotdev module paths; target wasabi v4 (Wazuh 4.12.0) ([ed6532c](https://github.com/adversitydotdev/wazctl/commit/ed6532c32db78756ccf7ba4dd5a975524a63b884))

## [0.5.0](https://github.com/adversitydotdev/wazctl/compare/v0.4.2...v0.5.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **rules:** rule test files now use camelCase keys throughout. Rename `expected_outcome` to `expectedOutcome` in existing rule files. The JSON schema keys changed to match (`rule_id` → `ruleId`, `rule_name` → `ruleName`, `rule_author` → `ruleAuthor`, `rule_content` → `ruleContent`). ([4589a43](https://github.com/adversitydotdev/wazctl/commit/4589a43))
* **auth:** `wazuh.skipTlsVerify` is now honored when authenticating; previously TLS verification was always skipped. Set `skipTlsVerify: true` for self-signed managers. ([78756a3](https://github.com/adversitydotdev/wazctl/commit/78756a3))
* **localenv:** `localenv docker` now requires exactly one of `--start`, `--stop`, `--clean`. ([d133093](https://github.com/adversitydotdev/wazctl/commit/d133093))


### Features

* add CI, release-please releases, and --version flag ([d59438a](https://github.com/adversitydotdev/wazctl/commit/d59438a3770141f70cb678a8bc55cae346adbab2))
* **agents:** add `agents restart` and `agents upgrade` commands; both require agent IDs or `--all` ([f21b9a2](https://github.com/adversitydotdev/wazctl/commit/f21b9a2))
* linux/arm64 release binaries ([d59438a](https://github.com/adversitydotdev/wazctl/commit/d59438a3770141f70cb678a8bc55cae346adbab2))


### Bug Fixes

* **auth:** fix panic on network errors and missing config; report HTTP status and empty-token failures instead of printing an empty line ([78756a3](https://github.com/adversitydotdev/wazctl/commit/78756a3))
* **api:** surface Wazuh API error bodies instead of exiting via `log.Fatalf` or swallowing them ([78756a3](https://github.com/adversitydotdev/wazctl/commit/78756a3))
* **user:** check status and request errors when creating indexer users ([78756a3](https://github.com/adversitydotdev/wazctl/commit/78756a3))
* **cli:** errors print to stderr and exit non-zero ([78756a3](https://github.com/adversitydotdev/wazctl/commit/78756a3))
* **localenv:** no longer calls methods on a nil manager after setup errors ([d133093](https://github.com/adversitydotdev/wazctl/commit/d133093))
* **rules:** `ruleContent` was mapped to the wrong key; multi-line rule content and commands now scaffold as valid YAML; `ruleAuthor` is optional ([9d4a97b](https://github.com/adversitydotdev/wazctl/commit/9d4a97b), [4589a43](https://github.com/adversitydotdev/wazctl/commit/4589a43))
* **release:** releases ship a valid `cosign.pub`; v0.4.x shipped an empty key, so their signatures can't be verified. `checksums.txt` is now signed as a sigstore bundle (`checksums.txt.sigstore.json`) ([d59438a](https://github.com/adversitydotdev/wazctl/commit/d59438a3770141f70cb678a8bc55cae346adbab2), [314b1fc](https://github.com/adversitydotdev/wazctl/commit/314b1fc))
* remove placeholder `--toggle` flag ([d133093](https://github.com/adversitydotdev/wazctl/commit/d133093))
