#!/usr/bin/env bash
set -euo pipefail

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: Rust toolchain (cargo) is required. Install from https://rustup.rs" >&2
  exit 1
fi

if ! command -v protoc >/dev/null 2>&1; then
  echo "error: protobuf compiler (protoc) is required." >&2
  echo "  macOS:  brew install protobuf" >&2
  echo "  Debian: sudo apt-get install -y protobuf-compiler" >&2
  exit 1
fi

if [ "${1:-}" = "--clearadi" ]; then
  echo "Installing clearadi-server from https://github.com/ehmo/imsg ..."
  cargo install --git https://github.com/ehmo/imsg clearadi-server --locked
  echo "Installed: $(clearadi-server --version)"
  echo "Next step: run 'clearadi-server serve' to start the Anisette v1/v3 HTTP server."
  exit 0
fi

echo "Installing imsg from https://github.com/ehmo/imsg ..."
cargo install --git https://github.com/ehmo/imsg --locked
echo "Installed: $(imsg --version)"
echo "Tip: run './scripts/install.sh --clearadi' to also install the standalone clearadi-server binary."
echo "Next step: run 'imsg setup' to configure your account."
