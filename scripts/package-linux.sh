#!/usr/bin/env bash
# Собрать переносимый архив GUI + CLI; запускать из любого каталога.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)"
NAME="bratsk-v${VERSION}-linux-x86_64"
OUT="${BRATSK_DIST_DIR:-$ROOT/target/dist}"
BUILD_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
[[ "$(uname -sm)" == 'Linux x86_64' ]] || { echo 'Нужен Linux x86_64' >&2; exit 1; }
cargo build --release --locked -p bratsk-cli -p bratsk-gui
mkdir -p "$OUT"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir "$STAGE/$NAME"
install -m 755 "$BUILD_DIR/release/bratsk" "$BUILD_DIR/release/bratsk-cli" "$STAGE/$NAME/"
install -m 644 bratsk.example.toml docs/linux.md docs/display-validation-linux.md "$STAGE/$NAME/"
install -m 755 scripts/install-linux.py "$STAGE/$NAME/"
cp -R assets/linux/share "$STAGE/$NAME/"
tar -C "$STAGE" -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "$OUT/$NAME.tar.gz"
