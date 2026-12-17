#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/pyproject.toml" | head -n1)"
if [[ -z "$VERSION" ]]; then
  echo "Unable to read project version from pyproject.toml" >&2
  exit 1
fi

PACKAGE="inclusionguard"
DEB_VERSION="${VERSION}-1"
ARCH="all"
BUILD_ROOT="${ROOT}/.deb-build"
STAGE="${BUILD_ROOT}/${PACKAGE}_${DEB_VERSION}_${ARCH}"
OUT="${ROOT}/dist"

rm -rf "$BUILD_ROOT"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/lib/python3/dist-packages/inclusionguard" \
  "$STAGE/usr/bin" "$STAGE/usr/share/doc/inclusionguard" "$STAGE/usr/share/man/man1" "$OUT"

cp -a "$ROOT/inclusionguard/." "$STAGE/usr/lib/python3/dist-packages/inclusionguard/"
install -m 0755 "$ROOT/packaging/inclusionguard" "$STAGE/usr/bin/inclusionguard"
install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/inclusionguard/README.md"
install -m 0644 "$ROOT/packaging/copyright" "$STAGE/usr/share/doc/inclusionguard/copyright"
install -m 0644 "$ROOT/packaging/inclusionguard.1" "$STAGE/usr/share/man/man1/inclusionguard.1"
install -m 0644 "$ROOT/packaging/control" "$STAGE/DEBIAN/control"
sed -i "s/@VERSION@/$DEB_VERSION/g" "$STAGE/DEBIAN/control"
gzip -n -9 -c "$ROOT/packaging/changelog" > "$STAGE/usr/share/doc/inclusionguard/changelog.Debian.gz"

dpkg-deb --root-owner-group --build "$STAGE" "$OUT/${PACKAGE}_${DEB_VERSION}_${ARCH}.deb"
echo "Built: $OUT/${PACKAGE}_${DEB_VERSION}_${ARCH}.deb"
