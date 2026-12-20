#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-x86_64-unknown-linux-gnu}"
OUT_DIR="${2:-$ROOT_DIR/dist}"

export PATH="$HOME/.cargo/bin:$PATH"

echo "==> Building cpr-video-router for $TARGET..."
cargo build \
  --manifest-path "$ROOT_DIR/backend/Cargo.toml" \
  --release \
  --target "$TARGET"

BIN_PATH="$ROOT_DIR/backend/target/$TARGET/release/cpr-video-router"
mkdir -p "$OUT_DIR"

echo "==> Packaging plugin with cpr-plugin..."
cpr-plugin package \
  --manifest "$ROOT_DIR/plugin.json" \
  --binary "$BIN_PATH" \
  --target "$TARGET" \
  --output-dir "$OUT_DIR"

echo "==> Done:"
ls -lh "$OUT_DIR"
