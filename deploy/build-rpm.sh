#!/usr/bin/env bash
# Builds a portable static-musl Linux .rpm package natively on Fedora/RHEL/Rocky Linux
# using rustc's bundled `rust-lld` (.cargo/config.toml) and `rpmbuild`.
#
# Usage:
#   ./deploy/build-rpm.sh [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl] [--skip-build] [--offline]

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
    x86_64-unknown-linux-musl)  RPM_ARCH="x86_64" ;;
    aarch64-unknown-linux-musl) RPM_ARCH="aarch64" ;;
    *)
        echo "Unsupported target '${TARGET}' (expected x86_64-unknown-linux-musl or aarch64-unknown-linux-musl)." >&2
        exit 1
        ;;
esac

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "Error: required tool 'rpmbuild' is not installed." >&2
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

RPM_TOPDIR="${REPO_ROOT}/target/${TARGET}/rpmbuild"
OUT_DIR="${REPO_ROOT}/target/${TARGET}/rpm"
rm -rf "${RPM_TOPDIR}"
rm -f "${OUT_DIR}"/webstats-*.rpm
mkdir -p "${RPM_TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"

echo "==> Staging RPM sources and normalizing LF line endings..."
install -m 0755 "${BIN_PATH}" "${RPM_TOPDIR}/SOURCES/webstats"
for asset in deploy/config deploy/webstats.service deploy/zz-webstats-tmpfiles.conf deploy/httpd-webstats.conf deploy/update-geoip.sh README.md LICENSE; do
    base="$(basename "${asset}")"
    tr -d '\r' < "${REPO_ROOT}/${asset}" > "${RPM_TOPDIR}/SOURCES/${base}"
done
tr -d '\r' < "${REPO_ROOT}/deploy/webstats.spec" > "${RPM_TOPDIR}/SPECS/webstats.spec"

echo "==> Packaging RPM v${VERSION} via rpmbuild (RPM v4 portable format)..."
rpmbuild -bb \
    --target "${RPM_ARCH}" \
    --define "_topdir ${RPM_TOPDIR}" \
    --define "_pkg_version ${VERSION}" \
    --define "_rpmformat 4" \
    --define "dist %{nil}" \
    "${RPM_TOPDIR}/SPECS/webstats.spec"

BUILT_RPM="$(find "${RPM_TOPDIR}/RPMS" -type f -name '*.rpm' | head -n 1)"
if [[ -z "${BUILT_RPM}" ]]; then
    echo "Error: rpmbuild succeeded, but no .rpm file was found in '${RPM_TOPDIR}/RPMS'." >&2
    exit 1
fi

FINAL_RPM="${OUT_DIR}/$(basename "${BUILT_RPM}")"
cp -f "${BUILT_RPM}" "${FINAL_RPM}"
SIZE_KB="$(du -k "${FINAL_RPM}" | awk '{print $1}')"

echo ""
echo "SUCCESS: Built $(basename "${FINAL_RPM}") (${SIZE_KB} KB)"
echo "Path:    ${FINAL_RPM}"
