# Installation

You can install `wazctl` from prebuilt signed binaries, via `go install`, or by building from source.

!!! tip "Match your Wazuh version"
    Each `wazctl` release targets a specific Wazuh version (shown by `wazctl --version`). Pick the newest `wazctl` release built for a Wazuh version `<=` your server's version. See [Wazuh Compatibility](wazuh-compatibility.md) for details.

---

## Prebuilt Binaries (Recommended)

Prebuilt static binaries (`CGO_ENABLED=0`) for **Linux** and **macOS** (`amd64` and `arm64`) are published as `.tar.gz` archives on every [GitHub Release](https://github.com/adversitydotdev/wazctl/releases).

### Download & Verify with Cosign

Every release includes `checksums.txt`, a Sigstore bundle (`checksums.txt.sigstore.json`), and the public key (`cosign.pub`) so you can verify integrity and provenance before extracting:

```bash
# Example: download checksums, signature bundle, public key, and your platform archive
# from https://github.com/adversitydotdev/wazctl/releases

# 1. Verify the cosign signature on checksums.txt
cosign verify-blob \
  --key cosign.pub \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 2. Verify the archive SHA-256 checksum
sha256sum --ignore-missing -c checksums.txt

# 3. Extract and install into your PATH
tar -xzf wazctl_*.tar.gz
sudo mv wazctl /usr/local/bin/
```

---

## Install with `go install`

Requires **Go 1.24+** (matching `go.mod`).

```bash
go install github.com/adversitydotdev/wazctl@latest
```

Make sure `$(go env GOPATH)/bin` is in your `PATH`:

```bash
export PATH="$(go env GOPATH)/bin:$PATH"
```

!!! note
    `go install ...@latest` installs the newest `wazctl` release targeting the newest supported Wazuh version. To pin a specific release, replace `@latest` with a release tag such as `@v0.8.0`.

---

## Build from Source

```bash
git clone https://github.com/adversitydotdev/wazctl.git
cd wazctl
go build -o wazctl .
./wazctl --version
```

To embed a version string when building manually:

```bash
go build -ldflags "-X github.com/adversitydotdev/wazctl/cmd.version=v0.8.0" -o wazctl .
```

---

## Verify Installation

Run `wazctl --version` to verify the binary is on your `PATH` and see the target Wazuh version:

```bash
wazctl --version
```

Example output:

```text
wazctl version 0.8.0 (built for Wazuh 4.12.0)
```

---

## Shell Completions

`wazctl` provides Cobra's built-in shell completion generator for `bash`, `zsh`, `fish`, and `powershell`.

=== "Bash"

    ```bash
    # Current session
    source <(wazctl completion bash)

    # Persist on Linux
    wazctl completion bash | sudo tee /etc/bash_completion.d/wazctl > /dev/null

    # Persist on macOS (Homebrew bash-completion@2)
    wazctl completion bash > "$(brew --prefix)/etc/bash_completion.d/wazctl"
    ```

=== "Zsh"

    ```bash
    # Ensure shell completion is enabled in ~/.zshrc:
    # autoload -Uz compinit && compinit

    # Persist to a directory in $fpath
    wazctl completion zsh > "${fpath[1]}/_wazctl"
    ```

=== "Fish"

    ```bash
    # Current session
    wazctl completion fish | source

    # Persist
    wazctl completion fish > ~/.config/fish/completions/wazctl.fish
    ```

=== "PowerShell"

    ```powershell
    # Current session
    wazctl completion powershell | Out-String | Invoke-Expression

    # Persist: append the output to your $PROFILE
    wazctl completion powershell >> $PROFILE
    ```
