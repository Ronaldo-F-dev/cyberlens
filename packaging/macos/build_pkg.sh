#!/usr/bin/env bash
# Builds the CyberLens .pkg installer and wraps it in a .dmg. macOS-only
# (pkgbuild/productbuild/hdiutil are all macOS system tools) — run on a
# macos-latest GitHub Actions runner, not locally in this Linux sandbox.
#
# Usage: build_pkg.sh <version> <path-to-cyberlens-binary> <output-dir>
set -euo pipefail

VERSION="$1"
BINARY="$2"
OUTPUT_DIR="$3"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT

PAYLOAD="$STAGING/payload/usr/local/bin"
mkdir -p "$PAYLOAD"
cp "$BINARY" "$PAYLOAD/cyberlens"
chmod 755 "$PAYLOAD/cyberlens"

mkdir -p "$OUTPUT_DIR"

pkgbuild \
    --root "$STAGING/payload" \
    --identifier com.cyberlens.cli \
    --version "$VERSION" \
    --install-location / \
    "$STAGING/cyberlens-cli.pkg"

productbuild \
    --distribution "$SCRIPT_DIR/distribution.xml" \
    --resources "$SCRIPT_DIR/resources" \
    --package-path "$STAGING" \
    "$STAGING/CyberLens.pkg"

DMG_DIR="$STAGING/dmg_root"
mkdir -p "$DMG_DIR"
cp "$STAGING/CyberLens.pkg" "$DMG_DIR/CyberLens.pkg"

hdiutil create \
    -volname "CyberLens $VERSION" \
    -srcfolder "$DMG_DIR" \
    -ov -format UDZO \
    "$OUTPUT_DIR/cyberlens-${VERSION}.dmg"

echo "Built $OUTPUT_DIR/cyberlens-${VERSION}.dmg"
