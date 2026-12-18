#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="$(grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCH="x86_64"
OUT="$ROOT/dist"
TOP="$ROOT/dist/.rpmbuild"

command -v rpmbuild >/dev/null 2>&1 || { echo "rpmbuild not found. Install rpm-build (or rpm-tools)."; exit 1; }

rm -rf "$TOP"
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$OUT"

cargo build --release

TARBALL="vinject-${VERSION}.tar.gz"
STAGE="$TOP/SOURCES/vinject-${VERSION}"
mkdir -p "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/icons/hicolor/scalable/apps" "$STAGE/usr/share/doc/vinject"
install -m 0755 "$ROOT/target/release/vinject" "$STAGE/usr/bin/vinject"
install -m 0644 "$ROOT/packaging/vinject.desktop" "$STAGE/usr/share/applications/vinject.desktop"
install -m 0644 "$ROOT/assets/vinject.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/vinject.svg"
install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/vinject/README.md"
# also include source
mkdir -p "$STAGE/usr/share/vinject/src"
cp -r "$ROOT/src" "$ROOT/helper" "$ROOT/Cargo.toml" "$ROOT/build.rs" "$ROOT/README.md" "$STAGE/usr/share/vinject/src/"

tar -C "$TOP/SOURCES" -czf "$TOP/SOURCES/$TARBALL" "vinject-${VERSION}"

cat > "$TOP/SPECS/vinject.spec" <<SPEC
%global debug_package %{nil}
%global __os_install_post %{nil}

Name:           vinject
Version:        ${VERSION}
Release:        1%{?dist}
Summary:        DLL injector for Wine/Proton Windows processes
License:        MIT
URL:            https://example.invalid/vinject
Source0:        ${TARBALL}
BuildArch:      ${ARCH}
AutoReqProv:    no
Requires:       glibc libgcc mesa-libGL libX11 libXcursor libXrandr libXi libxkbcommon wayland-client
Recommends:     wine

%description
A native Linux GUI for injecting DLLs into Windows processes running
under Wine or Proton. Supports LoadLibrary and LdrLoadDll-based injection,
automatic Wine/Proton prefix detection, and a multi-DLL queue.

%prep
%setup -q

%build
# prebuilt binary is included in the source tarball

%install
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/share/applications
mkdir -p %{buildroot}/usr/share/icons/hicolor/scalable/apps
mkdir -p %{buildroot}/usr/share/doc/vinject
mkdir -p %{buildroot}/usr/share/vinject/src
cp -a usr/bin/vinject %{buildroot}/usr/bin/vinject
cp -a usr/share/applications/vinject.desktop %{buildroot}/usr/share/applications/vinject.desktop
cp -a usr/share/icons/hicolor/scalable/apps/vinject.svg %{buildroot}/usr/share/icons/hicolor/scalable/apps/vinject.svg
cp -a usr/share/doc/vinject/README.md %{buildroot}/usr/share/doc/vinject/README.md
cp -a usr/share/vinject/src/* %{buildroot}/usr/share/vinject/src/ || true

%files
%{_bindir}/vinject
%{_datadir}/applications/vinject.desktop
%{_datadir}/icons/hicolor/scalable/apps/vinject.svg
%{_datadir}/doc/vinject/README.md
%{_datadir}/vinject/src

%changelog
* Fri Dec 18 2026 vinject contributors <noreply@localhost> - ${VERSION}-1
- Initial package
SPEC

rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/vinject.spec"

cp "$TOP"/RPMS/${ARCH}/vinject-*.rpm "$OUT"/
echo "Built RPM(s) in $OUT/"
