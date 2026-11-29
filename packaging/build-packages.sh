#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <release-tag> <lagran-control-binary> <output-dir>" >&2
    exit 2
fi
TAG=${1#v}
BINARY=$(realpath "$2")
OUTPUT=$(realpath -m "$3")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[[ -f "$BINARY" ]] || { echo "binary not found: $BINARY" >&2; exit 1; }
command -v dpkg-deb >/dev/null || { echo 'dpkg-deb is required' >&2; exit 1; }
if ! command -v rpmbuild >/dev/null && [[ "${SKIP_RPM:-false}" != true ]]; then
    echo 'rpmbuild is required (install rpm-build), or set SKIP_RPM=true for a Debian-only build' >&2
    exit 1
fi

if [[ "$TAG" =~ ^([0-9]+\.[0-9]+\.[0-9]+)([-+].*)?$ ]]; then
    DEB_VERSION=$TAG
    RPM_VERSION=${BASH_REMATCH[1]}
    suffix=${BASH_REMATCH[2]#[-+]}
    if [[ -n "$suffix" ]]; then
        RPM_RELEASE="0.$(printf '%s' "$suffix" | sed 's/[^A-Za-z0-9.]/./g')"
    else
        RPM_RELEASE=1
    fi
else
    safe_tag=$(printf '%s' "$TAG" | sed 's/[^A-Za-z0-9.+~]/./g')
    DEB_VERSION="0.1.0~$safe_tag"
    RPM_VERSION=0.1.0
    RPM_RELEASE="0.$(printf '%s' "$safe_tag" | sed 's/[^A-Za-z0-9.]/./g')"
fi

mkdir -p "$OUTPUT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

DEB="$TMP/deb"
install -D -m 0755 "$BINARY" "$DEB/usr/bin/lagran-control"
install -D -m 0755 "$ROOT/packaging/control/configure" "$DEB/usr/lib/lagran-control/configure"
install -D -m 0644 "$ROOT/packaging/control/control.env.template" "$DEB/usr/share/lagran-control/control.env.template"
install -D -m 0644 "$ROOT/packaging/control/lagran-control.service" "$DEB/lib/systemd/system/lagran-control.service"
install -D -m 0644 "$ROOT/packaging/control/lagran-update.service" "$DEB/lib/systemd/system/lagran-update.service"
install -D -m 0644 "$ROOT/packaging/control/lagran-update.path" "$DEB/lib/systemd/system/lagran-update.path"
install -D -m 0755 "$ROOT/update.sh" "$DEB/usr/bin/lagran-update"
install -D -m 0644 "$ROOT/packaging/deb/postinst" "$DEB/DEBIAN/postinst"
install -D -m 0644 "$ROOT/packaging/deb/prerm" "$DEB/DEBIAN/prerm"
install -D -m 0644 "$ROOT/packaging/deb/postrm" "$DEB/DEBIAN/postrm"
sed "s/@VERSION@/$DEB_VERSION/" "$ROOT/packaging/deb/control" > "$DEB/DEBIAN/control"
chmod 0755 "$DEB/DEBIAN/postinst" "$DEB/DEBIAN/prerm" "$DEB/DEBIAN/postrm"
dpkg-deb --root-owner-group --build "$DEB" "$OUTPUT/lagran-control_${DEB_VERSION}_amd64.deb" >/dev/null

if command -v rpmbuild >/dev/null; then
    TOP="$TMP/rpmbuild"
    mkdir -p "$TOP/BUILD" "$TOP/BUILDROOT" "$TOP/RPMS" "$TOP/SOURCES" "$TOP/SPECS" "$TOP/SRPMS"
    install -m 0755 "$BINARY" "$TOP/SOURCES/lagran-control"
    install -m 0755 "$ROOT/packaging/control/configure" "$TOP/SOURCES/configure"
    install -m 0644 "$ROOT/packaging/control/control.env.template" "$TOP/SOURCES/control.env.template"
    install -m 0644 "$ROOT/packaging/control/lagran-control.service" "$TOP/SOURCES/lagran-control.service"
    install -m 0644 "$ROOT/packaging/control/lagran-update.service" "$TOP/SOURCES/lagran-update.service"
    install -m 0644 "$ROOT/packaging/control/lagran-update.path" "$TOP/SOURCES/lagran-update.path"
    install -m 0644 "$ROOT/update.sh" "$TOP/SOURCES/update.sh"
    install -m 0644 "$ROOT/packaging/rpm/lagran-control.spec" "$TOP/SPECS/lagran-control.spec"
    rpmbuild -bb --define "_topdir $TOP" --define "pkg_version $RPM_VERSION" --define "pkg_release $RPM_RELEASE" "$TOP/SPECS/lagran-control.spec" >/dev/null
    find "$TOP/RPMS" -type f -name '*.rpm' -exec cp -t "$OUTPUT" '{}' +
fi
printf 'Built packages in %s:\n' "$OUTPUT"
ls -lh "$OUTPUT"/lagran-control_*.deb
if compgen -G "$OUTPUT/lagran-control-*.rpm" >/dev/null; then
    ls -lh "$OUTPUT"/lagran-control-*.rpm
fi
