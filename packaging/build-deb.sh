#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="$(grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKGNAME="vinject_${VERSION}_${ARCH}"
OUT="$ROOT/dist"
STAGE="$ROOT/dist/.deb-stage/$PKGNAME"

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/icons/hicolor/scalable/apps" "$STAGE/usr/share/doc/vinject" "$OUT"

cargo build --release

install -m 0755 "$ROOT/target/release/vinject" "$STAGE/usr/bin/vinject"
install -m 0644 "$ROOT/packaging/vinject.desktop" "$STAGE/usr/share/applications/vinject.desktop"
install -m 0644 "$ROOT/assets/vinject.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/vinject.svg"
install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/vinject/README.md"

SIZE=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: vinject
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: vinject contributors <noreply@localhost>
Installed-Size: ${SIZE}
Depends: libc6, libgcc-s1, libgl1, libx11-6, libxcursor1, libxrandr2, libxi6, libxkbcommon0, libwayland-client0
Recommends: wine | wine64 | wine-staging
Description: DLL injector for Wine/Proton Windows processes
 A native Linux GUI for injecting DLLs into Windows processes running
 under Wine or Proton. Supports LoadLibrary and LdrLoadDll-based injection,
 automatic Wine/Proton prefix detection, and a multi-DLL queue.
EOF

# Use fakeroot if available for correct ownership
if command -v fakeroot >/dev/null 2>&1; then
  fakeroot dpkg-deb --build "$STAGE" "$OUT/${PKGNAME}.deb"
else
  dpkg-deb --build "$STAGE" "$OUT/${PKGNAME}.deb"
fi

echo "Built: $OUT/${PKGNAME}.deb"
