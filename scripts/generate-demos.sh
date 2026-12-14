#!/usr/bin/env bash
set -euo pipefail

# Regenerate all README demo GIFs in assets/ from demos/tapes/*.tape using VHS
# and the deterministic Wazuh API mock server (demos/mockserver).
#
# Usage:
#   ./scripts/generate-demos.sh           # regenerate all tapes
#   ./scripts/generate-demos.sh overview  # regenerate a single tape by basename

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAPE_DIR="$REPO_ROOT/demos/tapes"
ASSETS_DIR="$REPO_ROOT/assets"

if ! command -v vhs >/dev/null 2>&1; then
  echo "error: 'vhs' CLI is not installed (see https://github.com/charmbracelet/vhs)" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
MOCK_PID=""
cleanup() {
  if [ -n "$MOCK_PID" ]; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

mkdir -p "$TMP_DIR/bin" "$ASSETS_DIR"

# Read the current release version from .release-please-manifest.json for --version output.
VERSION="$(sed -n 's/.*"\.": *"\([^"]*\)".*/\1/p' "$REPO_ROOT/.release-please-manifest.json" | head -n 1)"
VERSION="${VERSION:-dev}"

echo "Building wazctl (version $VERSION) and demo mockserver..."
(
  cd "$REPO_ROOT"
  go build -ldflags "-X github.com/adversitydotdev/wazctl/cmd.version=$VERSION" -o "$TMP_DIR/bin/wazctl" .
  go build -o "$TMP_DIR/bin/mockserver" ./demos/mockserver
)

PORT_FILE="$TMP_DIR/mock.port"
"$TMP_DIR/bin/mockserver" -addr 127.0.0.1:0 -port-file "$PORT_FILE" &
MOCK_PID=$!

for _ in $(seq 1 50); do
  if [ -s "$PORT_FILE" ]; then
    break
  fi
  sleep 0.1
done
if [ ! -s "$PORT_FILE" ]; then
  echo "error: demo mockserver failed to bind a port" >&2
  exit 1
fi
PORT="$(tr -d '\r\n' < "$PORT_FILE")"

cat > "$TMP_DIR/.wazctl.yaml" <<EOF
wazuh:
  endpoint: 127.0.0.1
  port: "$PORT"
  protocol: http
  wuiUsername: wazuh-wui
  wuiPassword: demo-password
  skipTlsVerify: true
  httpDebug: false
EOF
chmod 600 "$TMP_DIR/.wazctl.yaml"

export PATH="$TMP_DIR/bin:$PATH"
export WAZCTL_CONFIG="$TMP_DIR/.wazctl.yaml"

if [ "$#" -gt 0 ]; then
  TAPES=()
  for name in "$@"; do
    name="${name%.tape}"
    TAPES+=("$TAPE_DIR/$name.tape")
  done
else
  TAPES=("$TAPE_DIR"/*.tape)
fi

for tape in "${TAPES[@]}"; do
  if [ ! -f "$tape" ]; then
    echo "error: tape not found: $tape" >&2
    exit 1
  fi
  base="$(basename "$tape" .tape)"
  out="$ASSETS_DIR/demo-$base.gif"
  workdir="$TMP_DIR/work-$base"
  mkdir -p "$workdir"
  echo "Recording $base -> ${out#"$REPO_ROOT"/}"
  (
    cd "$workdir"
    vhs "$tape" -o "$out"
  )
done

echo "Done! Generated GIFs in ${ASSETS_DIR#"$REPO_ROOT"/}/"
