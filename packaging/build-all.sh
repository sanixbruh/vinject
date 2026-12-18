#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p dist

echo "==> Building release binary"
cargo build --release

echo
if command -v dpkg-deb >/dev/null 2>&1; then
  echo "==> Building .deb"
  ./packaging/build-deb.sh || echo "DEB build failed (non-fatal)"
else
  echo "==> Skipping .deb (dpkg-deb not found). On Arch: build on a Debian/Ubuntu host or install dpkg."
fi

echo
if command -v rpmbuild >/dev/null 2>&1; then
  echo "==> Building .rpm"
  ./packaging/build-rpm.sh || echo "RPM build failed (non-fatal)"
else
  echo "==> Skipping .rpm (rpmbuild not found)."
fi

echo
if command -v appimagetool >/dev/null 2>&1; then
  echo "==> Building AppImage"
  ./packaging/build-appimage.sh || echo "AppImage build failed (non-fatal)"
else
  echo "==> Skipping AppImage (appimagetool not found)."
fi

echo
echo "==> Artifacts:"
ls -lh "$ROOT/dist" | sed -n '1,120p'
