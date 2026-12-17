#!/usr/bin/env bash
# Downloads and installs free monthly DB-IP Lite Country (or City) and ASN .mmdb databases
# into /var/lib/GeoIP for offline GeoIP & ASN enrichment in webstats, then triggers a live rescan.
#
# DB-IP Lite databases are licensed under Creative Commons Attribution 4.0 International (CC BY 4.0)
# — IP Geolocation by DB-IP (https://db-ip.com).
#
# Usage:
#   sudo /usr/share/doc/webstats/update-geoip.sh [--city] [--dir /var/lib/GeoIP]

set -euo pipefail

DEST_DIR="/var/lib/GeoIP"
GEO_EDITION="country"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --city)
            GEO_EDITION="city"
            shift
            ;;
        --dir)
            DEST_DIR="${2:?--dir requires a target directory}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--city] [--dir /var/lib/GeoIP]"
            echo "  --city         Download DB-IP Lite City instead of Country (~35 MB vs ~4 MB)"
            echo "  --dir <PATH>   Destination directory (default: /var/lib/GeoIP)"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

for cmd in curl gzip grep mv install; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Error: required command '${cmd}' is not installed." >&2
        exit 1
    fi
done

install -d -m 0755 "${DEST_DIR}"

CUR_YM="$(date -u +%Y-%m)"
PREV_YM="$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m 2>/dev/null || date -u +%Y-%m)"

download_mmdb() {
    local kind="$1"
    local out_name="$2"
    local tmp_gz="${DEST_DIR}/.${out_name}.$$.gz"
    local tmp_mmdb="${DEST_DIR}/.${out_name}.$$.tmp"
    local fetched=""

    trap 'rm -f "${tmp_gz}" "${tmp_mmdb}"' RETURN

    for ym in "${CUR_YM}" "${PREV_YM}"; do
        local url="https://download.db-ip.com/free/dbip-${kind}-lite-${ym}.mmdb.gz"
        echo "==> Fetching ${url} ..."
        if curl -fsSL --connect-timeout 15 --max-time 180 -o "${tmp_gz}" "${url}" 2>/dev/null; then
            fetched="${ym}"
            break
        fi
    done

    if [[ -z "${fetched}" ]]; then
        echo "Error: failed to download DB-IP Lite '${kind}' archive for ${CUR_YM} or ${PREV_YM}." >&2
        return 1
    fi

    gzip -dc "${tmp_gz}" > "${tmp_mmdb}"
    rm -f "${tmp_gz}"

    if ! grep -qa 'MaxMind\.com' "${tmp_mmdb}"; then
        echo "Error: decompressed '${out_name}' failed MMDB v2 magic marker verification." >&2
        return 1
    fi

    chmod 0644 "${tmp_mmdb}"
    mv -f "${tmp_mmdb}" "${DEST_DIR}/${out_name}"
    echo "    Installed ${DEST_DIR}/${out_name} (${fetched})"
}

download_mmdb "${GEO_EDITION}" "dbip-${GEO_EDITION}-lite.mmdb"
download_mmdb "asn" "dbip-asn-lite.mmdb"

if [[ "${GEO_EDITION}" == "city" && -f "${DEST_DIR}/dbip-country-lite.mmdb" ]]; then
    rm -f "${DEST_DIR}/dbip-country-lite.mmdb"
fi

if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "${DEST_DIR}" >/dev/null 2>&1 || :
fi

# Trigger an immediate hot-reload in webstats if the daemon is running locally
BIND_ADDR="127.0.0.1:8080"
if [[ -r /etc/webstats/config ]]; then
    CFG_BIND="$(awk -F'=' '/^[[:space:]]*(bind|bind_addr)[[:space:]]*=/ {
        sub(/#.*/, "", $2);
        gsub(/^[[:space:]"\x27]+|[[:space:]"\x27]+$/, "", $2);
        if ($2 != "") print $2;
    }' /etc/webstats/config | tail -n 1)"
    if [[ -n "${CFG_BIND}" ]]; then
        BIND_ADDR="${CFG_BIND/#0.0.0.0:/127.0.0.1:}"
    fi
fi

if curl -fsS --max-time 5 -X POST "http://${BIND_ADDR}/api/refresh" >/dev/null 2>&1; then
    echo "==> Triggered live webstats rescan on http://${BIND_ADDR}"
else
    echo "==> Done. webstats will pick up '${DEST_DIR}' automatically on its next 60s scan (or click 'Rescan Logs')."
fi
