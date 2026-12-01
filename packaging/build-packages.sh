#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <release-tag> <lagran-control-binary> <output-dir>" >&2
    echo "  edge/dns binaries: \$EDGE_BINARY/\$DNS_BINARY, or lagran-edge/lagran-dns next to the control binary" >&2
    exit 2
fi
TAG=${1#v}
BINARY=$(realpath "$2")
OUTPUT=$(realpath -m "$3")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[[ -f "$BINARY" ]] || { echo "binary not found: $BINARY" >&2; exit 1; }

# 边缘节点包和 control 用同一批产物构建，默认取 control 旁边的 lagran-edge。
EDGE_BINARY=${EDGE_BINARY:-$(dirname "$BINARY")/lagran-edge}
if [[ ! -f "$EDGE_BINARY" ]]; then
    echo "edge binary not found: $EDGE_BINARY" >&2
    echo "  put lagran-edge next to lagran-control, or set EDGE_BINARY=/path/to/lagran-edge" >&2
    exit 1
fi
EDGE_BINARY=$(realpath "$EDGE_BINARY")

# 权威 DNS 包同样取 control 旁边的 lagran-dns。
DNS_BINARY=${DNS_BINARY:-$(dirname "$BINARY")/lagran-dns}
if [[ ! -f "$DNS_BINARY" ]]; then
    echo "dns binary not found: $DNS_BINARY" >&2
    echo "  put lagran-dns next to lagran-control, or set DNS_BINARY=/path/to/lagran-dns" >&2
    exit 1
fi
DNS_BINARY=$(realpath "$DNS_BINARY")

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

# ---------------------------------------------------------------- Debian：control
DEB="$TMP/deb"
install -D -m 0755 "$BINARY" "$DEB/usr/bin/lagran-control"
install -D -m 0755 "$ROOT/packaging/control/configure" "$DEB/usr/lib/lagran-control/configure"
install -D -m 0644 "$ROOT/packaging/control/control.env.template" "$DEB/usr/share/lagran-control/control.env.template"
install -D -m 0644 "$ROOT/packaging/control/lagran-control.service" "$DEB/lib/systemd/system/lagran-control.service"
install -D -m 0644 "$ROOT/packaging/control/lagran-update.service" "$DEB/lib/systemd/system/lagran-update.service"
install -D -m 0644 "$ROOT/packaging/control/lagran-update.path" "$DEB/lib/systemd/system/lagran-update.path"
install -D -m 0755 "$ROOT/update.sh" "$DEB/usr/bin/lagran-update"
install -D -m 0644 "$ROOT/packaging/control/logrotate.d/lagran-control" "$DEB/etc/logrotate.d/lagran-control"
install -D -m 0644 "$ROOT/packaging/deb/postinst" "$DEB/DEBIAN/postinst"
install -D -m 0644 "$ROOT/packaging/deb/prerm" "$DEB/DEBIAN/prerm"
install -D -m 0644 "$ROOT/packaging/deb/postrm" "$DEB/DEBIAN/postrm"
sed "s/@VERSION@/$DEB_VERSION/" "$ROOT/packaging/deb/control" > "$DEB/DEBIAN/control"
printf '/etc/logrotate.d/lagran-control\n' > "$DEB/DEBIAN/conffiles"
chmod 0755 "$DEB/DEBIAN/postinst" "$DEB/DEBIAN/prerm" "$DEB/DEBIAN/postrm"
dpkg-deb --root-owner-group --build "$DEB" "$OUTPUT/lagran-control_${DEB_VERSION}_amd64.deb" >/dev/null

# ---------------------------------------------------------------- Debian：edge
DEB_EDGE="$TMP/deb-edge"
install -D -m 0755 "$EDGE_BINARY" "$DEB_EDGE/usr/bin/lagran-edge"
install -D -m 0755 "$ROOT/packaging/edge/configure" "$DEB_EDGE/usr/lib/lagran-edge/configure"
install -D -m 0644 "$ROOT/packaging/edge/edge.env.template" "$DEB_EDGE/usr/share/lagran-edge/edge.env.template"
install -D -m 0644 "$ROOT/packaging/edge/lagran-edge.service" "$DEB_EDGE/lib/systemd/system/lagran-edge.service"
install -D -m 0644 "$ROOT/packaging/edge/lagran-edge-update.service" "$DEB_EDGE/lib/systemd/system/lagran-edge-update.service"
install -D -m 0644 "$ROOT/packaging/edge/lagran-edge-update.path" "$DEB_EDGE/lib/systemd/system/lagran-edge-update.path"
install -D -m 0755 "$ROOT/edge-update.sh" "$DEB_EDGE/usr/bin/lagran-edge-update"
install -D -m 0644 "$ROOT/packaging/edge/logrotate.d/lagran-edge" "$DEB_EDGE/etc/logrotate.d/lagran-edge"
install -D -m 0755 "$ROOT/packaging/deb/edge.postinst" "$DEB_EDGE/DEBIAN/postinst"
install -D -m 0755 "$ROOT/packaging/deb/edge.prerm" "$DEB_EDGE/DEBIAN/prerm"
install -D -m 0755 "$ROOT/packaging/deb/edge.postrm" "$DEB_EDGE/DEBIAN/postrm"
sed "s/@VERSION@/$DEB_VERSION/" "$ROOT/packaging/deb/edge.control" > "$DEB_EDGE/DEBIAN/control"
printf '/etc/logrotate.d/lagran-edge\n' > "$DEB_EDGE/DEBIAN/conffiles"
dpkg-deb --root-owner-group --build "$DEB_EDGE" "$OUTPUT/lagran-edge_${DEB_VERSION}_amd64.deb" >/dev/null

# ---------------------------------------------------------------- Debian：dns
DEB_DNS="$TMP/deb-dns"
install -D -m 0755 "$DNS_BINARY" "$DEB_DNS/usr/bin/lagran-dns"
install -D -m 0755 "$ROOT/packaging/dns/configure" "$DEB_DNS/usr/lib/lagran-dns/configure"
install -D -m 0644 "$ROOT/packaging/dns/dns.env.template" "$DEB_DNS/usr/share/lagran-dns/dns.env.template"
install -D -m 0644 "$ROOT/packaging/dns/lagran-dns.service" "$DEB_DNS/lib/systemd/system/lagran-dns.service"
install -D -m 0755 "$ROOT/packaging/deb/dns.postinst" "$DEB_DNS/DEBIAN/postinst"
install -D -m 0755 "$ROOT/packaging/deb/dns.prerm" "$DEB_DNS/DEBIAN/prerm"
install -D -m 0755 "$ROOT/packaging/deb/dns.postrm" "$DEB_DNS/DEBIAN/postrm"
sed "s/@VERSION@/$DEB_VERSION/" "$ROOT/packaging/deb/dns.control" > "$DEB_DNS/DEBIAN/control"
dpkg-deb --root-owner-group --build "$DEB_DNS" "$OUTPUT/lagran-dns_${DEB_VERSION}_amd64.deb" >/dev/null

# ---------------------------------------------------------------- RPM：control + edge
if command -v rpmbuild >/dev/null; then
    TOP="$TMP/rpmbuild"
    mkdir -p "$TOP/BUILD" "$TOP/BUILDROOT" "$TOP/RPMS" "$TOP/SOURCES" "$TOP/SPECS" "$TOP/SRPMS"

    # control 的源文件
    install -m 0755 "$BINARY" "$TOP/SOURCES/lagran-control"
    install -m 0755 "$ROOT/packaging/control/configure" "$TOP/SOURCES/configure"
    install -m 0644 "$ROOT/packaging/control/control.env.template" "$TOP/SOURCES/control.env.template"
    install -m 0644 "$ROOT/packaging/control/lagran-control.service" "$TOP/SOURCES/lagran-control.service"
    install -m 0644 "$ROOT/packaging/control/lagran-update.service" "$TOP/SOURCES/lagran-update.service"
    install -m 0644 "$ROOT/packaging/control/lagran-update.path" "$TOP/SOURCES/lagran-update.path"
    install -m 0644 "$ROOT/update.sh" "$TOP/SOURCES/update.sh"
    install -m 0644 "$ROOT/packaging/control/logrotate.d/lagran-control" "$TOP/SOURCES/lagran-control.logrotate"
    install -m 0644 "$ROOT/packaging/rpm/lagran-control.spec" "$TOP/SPECS/lagran-control.spec"

    # edge 的源文件（文件名与 control 区分，避免同一个 SOURCES 目录冲突）
    install -m 0755 "$EDGE_BINARY" "$TOP/SOURCES/lagran-edge"
    install -m 0755 "$ROOT/packaging/edge/configure" "$TOP/SOURCES/edge-configure"
    install -m 0644 "$ROOT/packaging/edge/edge.env.template" "$TOP/SOURCES/edge.env.template"
    install -m 0644 "$ROOT/packaging/edge/lagran-edge.service" "$TOP/SOURCES/lagran-edge.service"
    install -m 0644 "$ROOT/packaging/edge/lagran-edge-update.service" "$TOP/SOURCES/lagran-edge-update.service"
    install -m 0644 "$ROOT/packaging/edge/lagran-edge-update.path" "$TOP/SOURCES/lagran-edge-update.path"
    install -m 0755 "$ROOT/edge-update.sh" "$TOP/SOURCES/edge-update.sh"
    install -m 0644 "$ROOT/packaging/edge/logrotate.d/lagran-edge" "$TOP/SOURCES/lagran-edge.logrotate"
    install -m 0644 "$ROOT/packaging/rpm/lagran-edge.spec" "$TOP/SPECS/lagran-edge.spec"

    # dns 的源文件
    install -m 0755 "$DNS_BINARY" "$TOP/SOURCES/lagran-dns"
    install -m 0755 "$ROOT/packaging/dns/configure" "$TOP/SOURCES/dns-configure"
    install -m 0644 "$ROOT/packaging/dns/dns.env.template" "$TOP/SOURCES/dns.env.template"
    install -m 0644 "$ROOT/packaging/dns/lagran-dns.service" "$TOP/SOURCES/lagran-dns.service"
    install -m 0644 "$ROOT/packaging/rpm/lagran-dns.spec" "$TOP/SPECS/lagran-dns.spec"

    for spec in lagran-control.spec lagran-edge.spec lagran-dns.spec; do
        rpmbuild -bb --define "_topdir $TOP" \
            --define "pkg_version $RPM_VERSION" --define "pkg_release $RPM_RELEASE" \
            "$TOP/SPECS/$spec" >/dev/null
    done
    find "$TOP/RPMS" -type f -name '*.rpm' -exec cp -t "$OUTPUT" '{}' +
fi

printf 'Built packages in %s:\n' "$OUTPUT"
ls -lh "$OUTPUT"/lagran-*.deb
if compgen -G "$OUTPUT/lagran-*.rpm" >/dev/null; then
    ls -lh "$OUTPUT"/lagran-*.rpm
fi
