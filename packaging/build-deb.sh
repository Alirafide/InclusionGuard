#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for tool in dpkg-deb install gzip sed python3 mktemp; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required build tool: $tool" >&2
    exit 1
  fi
done

for required in pyproject.toml inclusionguard/__init__.py inclusionguard/cli.py inclusionguard/monitor.py inclusionguard/gui.py inclusionguard/postscan.py packaging/inclusionguard-gui packaging/inclusionguard-post-json README.md CHANGELOG.md LICENSE docs/V3-PLATFORM.md packaging/control packaging/copyright packaging/changelog packaging/inclusionguard packaging/inclusionguard.1; do
  if [[ ! -f "$ROOT/$required" ]]; then
    echo "Required project file is missing: $required" >&2
    exit 1
  fi
done

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/pyproject.toml" | head -n1)"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid or missing project version in pyproject.toml: '$VERSION'" >&2
  exit 1
fi

PACKAGE="inclusionguard"
DEB_VERSION="${VERSION}-1"
ARCH="all"
BUILD_ROOT="$(mktemp -d "$ROOT/.deb-build.XXXXXX")"
STAGE="${BUILD_ROOT}/${PACKAGE}_${DEB_VERSION}_${ARCH}"
OUT="${ROOT}/dist"
trap 'rm -rf "$BUILD_ROOT"' EXIT

mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/lib/python3/dist-packages/inclusionguard" "$STAGE/usr/bin" "$STAGE/usr/share/doc/inclusionguard/docs" "$STAGE/usr/share/man/man1" "$OUT"

cp -a "$ROOT/inclusionguard/." "$STAGE/usr/lib/python3/dist-packages/inclusionguard/"
install -m 0755 "$ROOT/packaging/inclusionguard" "$STAGE/usr/bin/inclusionguard"
install -m 0755 "$ROOT/packaging/inclusionguard-gui" "$STAGE/usr/bin/inclusionguard-gui"
install -m 0755 "$ROOT/packaging/inclusionguard-post-json" "$STAGE/usr/bin/inclusionguard-post-json"
install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/inclusionguard/README.md"
install -m 0644 "$ROOT/CHANGELOG.md" "$STAGE/usr/share/doc/inclusionguard/CHANGELOG.md"
install -m 0644 "$ROOT/LICENSE" "$STAGE/usr/share/doc/inclusionguard/LICENSE"
install -m 0644 "$ROOT/packaging/copyright" "$STAGE/usr/share/doc/inclusionguard/copyright"
install -m 0644 "$ROOT/packaging/inclusionguard.1" "$STAGE/usr/share/man/man1/inclusionguard.1"
for doc in INSTALL-DEB LIVE-MONITOR ROADMAP EXAMPLES V3-PLATFORM; do
  source="$ROOT/docs/$doc.md"
  if [[ -f "$source" ]]; then
    install -m 0644 "$source" "$STAGE/usr/share/doc/inclusionguard/docs/$doc.md"
  fi
done

install -m 0644 "$ROOT/packaging/control" "$STAGE/DEBIAN/control"
sed -i "s/@VERSION@/$DEB_VERSION/g" "$STAGE/DEBIAN/control"
gzip -n -9 -c "$ROOT/packaging/changelog" > "$STAGE/usr/share/doc/inclusionguard/changelog.Debian.gz"

ARTIFACT="$OUT/${PACKAGE}_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$ARTIFACT"
[[ -s "$ARTIFACT" ]] || { echo "Debian artifact is missing or empty: $ARTIFACT" >&2; exit 1; }
PACKAGE_NAME="$(dpkg-deb --field "$ARTIFACT" Package)"
PACKAGE_VERSION="$(dpkg-deb --field "$ARTIFACT" Version)"
PACKAGE_ARCH="$(dpkg-deb --field "$ARTIFACT" Architecture)"
if [[ "$PACKAGE_NAME" != "$PACKAGE" || "$PACKAGE_VERSION" != "$DEB_VERSION" || "$PACKAGE_ARCH" != "$ARCH" ]]; then
  echo "Built package metadata does not match expected name/version/architecture." >&2
  exit 1
fi
dpkg-deb --info "$ARTIFACT" >/dev/null
dpkg-deb --contents "$ARTIFACT" >/dev/null
echo "Built and verified: $ARTIFACT"
