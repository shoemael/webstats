#!/usr/bin/env bash
# Builds a portable static-musl Debian/Ubuntu .deb package using `dpkg-deb`.
#
# Usage:
#   ./deploy/build-deb.sh [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl] [--skip-build] [--offline]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
    x86_64)  TARGET="x86_64-unknown-linux-musl" ;;
    aarch64) TARGET="aarch64-unknown-linux-musl" ;;
    *)
        echo "Unsupported host architecture '${HOST_ARCH}'; pass --target explicitly." >&2
        exit 1
        ;;
esac

SKIP_BUILD=0
CARGO_EXTRA_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            TARGET="${2:?--target requires a Rust target triple}"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --offline)
            CARGO_EXTRA_ARGS+=("--offline")
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl] [--skip-build] [--offline]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

case "${TARGET}" in
    x86_64-unknown-linux-musl)  DEB_ARCH="amd64" ;;
    aarch64-unknown-linux-musl) DEB_ARCH="arm64" ;;
    *)
        echo "Unsupported target '${TARGET}' (expected x86_64-unknown-linux-musl or aarch64-unknown-linux-musl)." >&2
        exit 1
        ;;
esac

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: required tool 'dpkg-deb' is not installed." >&2
    exit 1
fi

cd "${REPO_ROOT}"

VERSION="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ { print $2; exit }' Cargo.toml)"
if [[ -z "${VERSION}" ]]; then
    echo "Error: could not determine package version from Cargo.toml." >&2
    exit 1
fi

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    for cmd in cargo rustup; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            echo "Error: required tool '${cmd}' is not installed." >&2
            exit 1
        fi
    done
    echo "==> Checking Rust target '${TARGET}'..."
    if ! rustup target list --installed | grep -qx "${TARGET}"; then
        echo "    Installing Rust target '${TARGET}'..."
        rustup target add "${TARGET}"
    fi
    echo "==> Compiling static release binary v${VERSION} for '${TARGET}'..."
    cargo build --release --locked --target "${TARGET}" ${CARGO_EXTRA_ARGS[@]+"${CARGO_EXTRA_ARGS[@]}"}
fi

BIN_PATH="${REPO_ROOT}/target/${TARGET}/release/webstats"
if [[ ! -x "${BIN_PATH}" ]]; then
    echo "Error: compiled binary not found at '${BIN_PATH}'." >&2
    exit 1
fi

STAGE_DIR="${REPO_ROOT}/target/${TARGET}/deb-stage"
OUT_DIR="${REPO_ROOT}/target/${TARGET}/debian"
rm -rf "${STAGE_DIR}"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/etc/webstats" \
    "${STAGE_DIR}/usr/lib/systemd/system" \
    "${STAGE_DIR}/usr/lib/tmpfiles.d" \
    "${STAGE_DIR}/usr/share/doc/webstats" \
    "${STAGE_DIR}/var/lib/webstats" \
    "${OUT_DIR}"

echo "==> Staging Debian package filesystem and normalizing LF line endings..."
install -m 0755 "${BIN_PATH}" "${STAGE_DIR}/usr/bin/webstats"
tr -d '\r' < "${REPO_ROOT}/deploy/config" > "${STAGE_DIR}/etc/webstats/config"
chmod 0644 "${STAGE_DIR}/etc/webstats/config"

tr -d '\r' < "${REPO_ROOT}/deploy/webstats.service" > "${STAGE_DIR}/usr/lib/systemd/system/webstats.service"
chmod 0644 "${STAGE_DIR}/usr/lib/systemd/system/webstats.service"

cat > "${STAGE_DIR}/usr/lib/tmpfiles.d/zz-webstats.conf" <<'EOF'
# Preserve read-only POSIX ACLs and effective ACL mask for webstats on /var/log/apache2.
# Note: systemd-tmpfiles uses libacl acl_from_text(3), which requires 3-char triads (r-x / r--).
a+ /var/log/apache2 - - - - d:user:webstats:r-x,d:mask::r-x
a+ /var/log/apache2 - - - - user:webstats:r-x,mask::r-x
EOF
chmod 0644 "${STAGE_DIR}/usr/lib/tmpfiles.d/zz-webstats.conf"

for doc_asset in README.md LICENSE deploy/httpd-webstats.conf; do
    base="$(basename "${doc_asset}")"
    tr -d '\r' < "${REPO_ROOT}/${doc_asset}" > "${STAGE_DIR}/usr/share/doc/webstats/${base}"
    chmod 0644 "${STAGE_DIR}/usr/share/doc/webstats/${base}"
done
tr -d '\r' < "${REPO_ROOT}/deploy/update-geoip.sh" > "${STAGE_DIR}/usr/share/doc/webstats/update-geoip.sh"
chmod 0755 "${STAGE_DIR}/usr/share/doc/webstats/update-geoip.sh"
chmod 0750 "${STAGE_DIR}/var/lib/webstats"

INSTALLED_KB="$(du -sk "${STAGE_DIR}" | awk '{print $1}')"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: webstats
Version: ${VERSION}-1
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Depends: systemd, passwd, acl
Recommends: curl, gzip
Maintainer: Digital Graffiti LLC <contact@digitalgraffiti.org>
Homepage: https://github.com/shoemael/webstats
Description: Apache httpd/apache2 traffic, content audit, and posture dashboard server
 Single-binary Rust HTTP server that parses Apache access and error logs
 alongside live read-only inspection of /etc/apache2 (or /etc/httpd) and
 DocumentRoot to serve a self-contained internal traffic, GeoIP/ASN, and
 site-health dashboard.
EOF

cat > "${STAGE_DIR}/DEBIAN/conffiles" <<'EOF'
/etc/webstats/config
EOF

cat > "${STAGE_DIR}/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -e
NOLOGIN_BIN="/usr/sbin/nologin"
[ -x "$NOLOGIN_BIN" ] || NOLOGIN_BIN="/sbin/nologin"
getent group webstats >/dev/null || groupadd -r webstats
getent passwd webstats >/dev/null || useradd -r -M -g webstats -d /var/lib/webstats -s "$NOLOGIN_BIN" -c "webstats traffic dashboard service" webstats
exit 0
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    chown webstats:webstats /var/lib/webstats 2>/dev/null || :
    chmod 0750 /var/lib/webstats 2>/dev/null || :
    if [ -d /etc/webstats ]; then
        chown root:webstats /etc/webstats 2>/dev/null || :
        chmod 0770 /etc/webstats 2>/dev/null || :
    fi
    if [ -f /etc/webstats/config ]; then
        chown root:webstats /etc/webstats/config 2>/dev/null || :
        chmod 0660 /etc/webstats/config 2>/dev/null || :
    fi
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/zz-webstats.conf >/dev/null 2>&1 || :
    if command -v setfacl >/dev/null 2>&1; then
        for d in /var/log/apache2 /var/log/httpd; do
            if [ -d "$d" ]; then
                setfacl -m u:webstats:rx,m::rx "$d" 2>/dev/null || :
                setfacl -d -m u:webstats:rX,m::rX "$d" 2>/dev/null || :
                find "$d" -mindepth 1 -exec setfacl -m u:webstats:rX {} + 2>/dev/null || :
            fi
        done
    fi
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ -z "$2" ]; then
        systemctl preset webstats.service >/dev/null 2>&1 || :
    else
        systemctl try-restart webstats.service >/dev/null 2>&1 || :
    fi
fi
exit 0
EOF

cat > "${STAGE_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ]; then
    systemctl --no-reload disable --now webstats.service >/dev/null 2>&1 || :
fi
exit 0
EOF

cat > "${STAGE_DIR}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
systemctl daemon-reload >/dev/null 2>&1 || :
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if command -v setfacl >/dev/null 2>&1; then
        for d in /var/log/apache2 /var/log/httpd; do
            if [ -d "$d" ]; then
                setfacl -x u:webstats "$d" 2>/dev/null || :
                setfacl -d -x u:webstats "$d" 2>/dev/null || :
                find "$d" -mindepth 1 -exec setfacl -x u:webstats {} + 2>/dev/null || :
            fi
        done
    fi
fi
if [ "$1" = "purge" ]; then
    rm -rf /var/lib/webstats 2>/dev/null || :
fi
exit 0
EOF

chmod 0644 "${STAGE_DIR}/DEBIAN/control" "${STAGE_DIR}/DEBIAN/conffiles"
chmod 0755 "${STAGE_DIR}/DEBIAN/preinst" "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/prerm" "${STAGE_DIR}/DEBIAN/postrm"

FINAL_DEB="${OUT_DIR}/webstats_${VERSION}-1_${DEB_ARCH}.deb"
rm -f "${FINAL_DEB}"

echo "==> Packaging DEB v${VERSION} (${DEB_ARCH}) via dpkg-deb..."
dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${FINAL_DEB}" >/dev/null

SIZE_KB="$(du -k "${FINAL_DEB}" | awk '{print $1}')"
echo ""
echo "SUCCESS: Built $(basename "${FINAL_DEB}") (${SIZE_KB} KB)"
echo "Path:    ${FINAL_DEB}"
