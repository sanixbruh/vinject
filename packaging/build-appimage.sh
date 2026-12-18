#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="$(grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCH="x86_64"
OUT="$ROOT/dist"
APPDIR="$ROOT/dist/.AppDir"

command -v appimagetool >/dev/null 2>&1 || { echo "appimagetool not found. Install it first (https://github.com/AppImage/appimagetool/releases)."; exit 1; }

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/256x256/apps" "$OUT"

cargo build --release

install -m 0755 "$ROOT/target/release/vinject" "$APPDIR/usr/bin/vinject"
install -m 0644 "$ROOT/packaging/vinject.desktop" "$APPDIR/vinject.desktop"
cp "$APPDIR/vinject.desktop" "$APPDIR/usr/share/applications/vinject.desktop"
install -m 0644 "$ROOT/assets/vinject.svg" "$APPDIR/vinject.svg"
cp "$APPDIR/vinject.svg" "$APPDIR/usr/share/icons/hicolor/256x256/apps/vinject.svg"

# AppRun
cat > "$APPDIR/AppRun" <<'RUN'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/vinject" "$@"
RUN
chmod +x "$APPDIR/AppRun"

# Minimal .DirIcon
cp "$ROOT/assets/vinject.svg" "$APPDIR/.DirIcon"

export ARCH
appimagetool "$APPDIR" "$OUT/vinject-${VERSION}-${ARCH}.AppImage"

echo "Built: $OUT/vinject-${VERSION}-${ARCH}.AppImage"
