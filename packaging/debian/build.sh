#!/usr/bin/env bash
# Assembles the .deb package around an already-built cyberlens binary
# (see packaging/pyinstaller/cyberlens.spec).
#
# Usage: build.sh <version> <path-to-cyberlens-binary> <output-dir>
set -euo pipefail

VERSION="$1"
BINARY="$2"
OUTPUT_DIR="$3"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT

mkdir -p "$STAGING/DEBIAN" "$STAGING/usr/bin"
sed "s/__VERSION__/$VERSION/" "$SCRIPT_DIR/control" > "$STAGING/DEBIAN/control"
cp "$SCRIPT_DIR/postinst" "$STAGING/DEBIAN/postinst"
chmod 755 "$STAGING/DEBIAN/postinst"

cp "$BINARY" "$STAGING/usr/bin/cyberlens"
chmod 755 "$STAGING/usr/bin/cyberlens"

mkdir -p "$OUTPUT_DIR"
dpkg-deb --build --root-owner-group "$STAGING" "$OUTPUT_DIR/cyberlens_${VERSION}_amd64.deb"

echo "Built $OUTPUT_DIR/cyberlens_${VERSION}_amd64.deb"
